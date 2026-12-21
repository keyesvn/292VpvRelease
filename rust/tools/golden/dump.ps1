# Compile and run the golden fixture dumper against the shipped 1.5.9 build.
#
# Kept out of `cargo xtask` because it needs a .NET Framework 4.8 toolchain and
# a pre-built legacy binary; the Rust workspace deliberately carries neither.
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$proj = Join-Path $PSScriptRoot 'GoldenDump.csproj'
$outDir = Join-Path $root 'crates\core\tests\golden'
$bin = Join-Path $PSScriptRoot 'bin'

& dotnet build $proj -c Release -o $bin --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet build thất bại ($LASTEXITCODE)" }

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
& (Join-Path $bin 'GoldenDump.exe') $outDir
if ($LASTEXITCODE -ne 0) { throw "GoldenDump thất bại ($LASTEXITCODE)" }

Write-Host "Fixture: $outDir"
