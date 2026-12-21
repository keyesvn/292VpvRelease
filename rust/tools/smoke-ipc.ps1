# End-to-end IPC smoke test: daemon in console mode + 292vpnctl.
#
# Every command runs with a hard timeout. A hang is the failure mode this script
# exists to catch: an unencodable reply frame used to leave the client waiting
# forever while the daemon silently dropped the frame.
#
# ASCII-only on purpose: Windows PowerShell 5.1 reads a BOM-less file as ANSI and
# mangles any non-ASCII text into a parse error.
param(
    [string]$Ctl = "$PSScriptRoot\..\target\debug\292vpnctl.exe",
    [string]$Svc = "$PSScriptRoot\..\target\debug\292vpn-svc.exe",
    [int]$TimeoutSeconds = 15
)

$ErrorActionPreference = 'Stop'
$failures = @()
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not (Test-Path $Ctl)) { throw "missing $Ctl" }
if (-not (Test-Path $Svc)) { throw "missing $Svc" }

Get-Process 292vpnctl, 292vpn-svc -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 500

$env:292VPN_LOG = 'info'
$svcOut = Join-Path $env:TEMP '292vpn-smoke-svc.log'
$svcErr = Join-Path $env:TEMP '292vpn-smoke-svc.err.log'
Remove-Item $svcOut, $svcErr -ErrorAction SilentlyContinue
$daemon = Start-Process -FilePath $Svc -ArgumentList '--console' `
    -RedirectStandardOutput $svcOut -RedirectStandardError $svcErr -PassThru

function Invoke-Ctl {
    param([string]$Name, [string[]]$Arguments = @())
    $out = Join-Path $env:TEMP "292vpn-smoke-$Name.out"
    $err = Join-Path $env:TEMP "292vpn-smoke-$Name.err"
    Remove-Item $out, $err -ErrorAction SilentlyContinue

    # `Start-Process -PassThru` does not reliably populate `ExitCode` on
    # Windows PowerShell 5.1, so the process is driven directly.
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Ctl
    # `ArgumentList` is .NET Core only; Windows PowerShell 5.1 runs on .NET
    # Framework, so build the command line by hand. Our arguments never contain
    # spaces, but quoting is still applied to stay correct.
    $psi.Arguments = (@($Name) + $Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    # Rust writes UTF-8; without this PowerShell 5.1 decodes with the ANSI
    # codepage and the Vietnamese error text turns into mojibake.
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $proc.Start() | Out-Null
    $stdout = $proc.StandardOutput.ReadToEndAsync()
    $stderr = $proc.StandardError.ReadToEndAsync()

    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
        $proc.Kill()
        return [pscustomobject]@{ Name = $Name; Hanged = $true; Code = $null; Out = ''; Err = '' }
    }

    return [pscustomobject]@{
        Name   = $Name
        Hanged = $false
        Code   = $proc.ExitCode
        Out    = $stdout.Result
        Err    = $stderr.Result
    }
}

try {
    # Wait for the pipe instead of sleeping a fixed amount.
    $ready = $false
    $probe = $null
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 250
        $probe = Invoke-Ctl 'status'
        if (-not $probe.Hanged -and $probe.Code -eq 0) { $ready = $true; break }
    }
    if (-not $ready) { throw "service never became ready" }

    # Commands that must succeed without activation.
    #
    # `diagnostics` writes under %ProgramData%\292VPN, which only SYSTEM and
    # Administrators may create. When the harness runs unelevated the command
    # must still fail *cleanly* (structured error, exit 1, no hang) — that is
    # what is asserted instead of success.
    foreach ($name in @('status', 'license', 'probe', 'update')) {
        $r = Invoke-Ctl $name
        if ($r.Hanged) { $failures += "${name}: hang"; continue }
        if ($r.Code -ne 0) { $failures += "${name}: exit $($r.Code) $($r.Err)" }
    }
    $r = Invoke-Ctl 'diagnostics'
    if ($r.Hanged) {
        $failures += 'diagnostics: hang'
    } elseif ($elevated) {
        if ($r.Code -ne 0) { $failures += "diagnostics: exit $($r.Code) $($r.Err)" }
    } else {
        if ($r.Code -eq 0) { $failures += 'diagnostics: unexpected success without admin' }
        elseif ($r.Err -notmatch 'n.i b.') { $failures += "diagnostics: unexpected message '$($r.Err.Trim())'" }
    }

    # Commands that must fail *cleanly* with a structured error, not hang.
    $r = Invoke-Ctl 'nodes'
    if ($r.Hanged) { $failures += 'nodes: hang' }
    elseif ($r.Code -eq 0) { $failures += 'nodes: must fail while unactivated' }
    elseif ($r.Err -notmatch 'k.ch ho.t') { $failures += "nodes: unexpected message '$($r.Err.Trim())'" }

    $r = Invoke-Ctl 'select' @('no-such-node')
    if ($r.Hanged) { $failures += 'select: hang' }
    elseif ($r.Code -eq 0) { $failures += 'select: unknown node id must fail' }

    $r = Invoke-Ctl 'mode' @('nonsense')
    if ($r.Hanged) { $failures += 'mode: hang' }
    elseif ($r.Code -eq 0) { $failures += 'mode: must reject an unknown value' }

    # Status must be parseable JSON with the documented fields.
    $r = Invoke-Ctl 'status'
    if (-not $r.Hanged -and $r.Code -eq 0) {
        try {
            $snap = $r.Out | ConvertFrom-Json
            foreach ($field in @('state', 'engine', 'kill_switch', 'service_version')) {
                if ($null -eq $snap.$field) { $failures += "status: missing field $field" }
            }
        } catch {
            $failures += "status: invalid JSON: $($r.Out)"
        }
    }

    # A client that is not installed next to the service must be refused.
    #
    # The copy goes into the same directory as the service so its own
    # `install_dir()` resolves correctly and the check that rejects it is the
    # *daemon's* allow-list, not the client's server-image check.
    $rogue = Join-Path (Split-Path $Svc) '292vpnctl-rogue.exe'
    Copy-Item $Ctl $rogue -Force
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $rogue
    $psi.Arguments = 'status'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardOutput = $true
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $proc.Start() | Out-Null
    $rogueErr = $proc.StandardError.ReadToEndAsync()
    $proc.StandardOutput.ReadToEndAsync() | Out-Null
    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
        $proc.Kill()
        $failures += 'rogue: hang'
    } elseif ($proc.ExitCode -eq 0) {
        $failures += 'rogue: must be refused'
    }
    Remove-Item $rogue -Force -ErrorAction SilentlyContinue
}
finally {
    Get-Process 292vpnctl -ErrorAction SilentlyContinue | Stop-Process -Force
    if ($daemon -and -not $daemon.HasExited) { Stop-Process -Id $daemon.Id -Force }
}

if ($failures.Count -gt 0) {
    Write-Host "[FAIL] IPC smoke test" -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  - $_" }
    Write-Host "`n--- daemon log ---"
    Get-Content $svcOut -Tail 30 -ErrorAction SilentlyContinue
    exit 1
}

Write-Host "[OK] IPC smoke test: 10 commands, no hang, structured errors" -ForegroundColor Green
