# Soak test: N connect/disconnect cycles, watching for leaked processes,
# leaked pipe clients, or state that drifts.
#
# Phase 2 exit criterion. Requires an activated device and at least one node,
# otherwise every `connect` fails immediately and the soak proves nothing — the
# script says so rather than reporting a green run.
#
# ASCII-only: Windows PowerShell 5.1 parses BOM-less files as ANSI.
param(
    [string]$Ctl = "$PSScriptRoot\..\target\debug\292vpnctl.exe",
    [string]$Svc = "$PSScriptRoot\..\target\debug\292vpn-svc.exe",
    [int]$Cycles = 100,
    [int]$ConnectTimeoutSeconds = 45,
    [int]$SettleSeconds = 3
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $Ctl)) { throw "missing $Ctl" }
if (-not (Test-Path $Svc)) { throw "missing $Svc" }

function Invoke-Ctl {
    param([string[]]$Arguments, [int]$TimeoutSeconds = 20)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Ctl
    $psi.Arguments = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $proc.Start() | Out-Null
    $stdout = $proc.StandardOutput.ReadToEndAsync()
    $stderr = $proc.StandardError.ReadToEndAsync()

    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
        $proc.Kill()
        return [pscustomobject]@{ Hanged = $true; Code = $null; Out = ''; Err = 'timeout' }
    }
    return [pscustomobject]@{
        Hanged = $false
        Code   = $proc.ExitCode
        Out    = $stdout.Result
        Err    = $stderr.Result
    }
}

function Get-Snapshot {
    $r = Invoke-Ctl @('status')
    if ($r.Hanged -or $r.Code -ne 0) { throw "status failed: $($r.Err)" }
    return $r.Out | ConvertFrom-Json
}

# Leftover engine processes from a previous aborted run would be counted as a
# leak of this run, so start from a clean slate.
Get-Process 292vpnctl, 292vpn-svc, sing-box -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 500

$env:292VPN_LOG = 'info'
$svcOut = Join-Path $env:TEMP '292vpn-soak-svc.log'
Remove-Item $svcOut -ErrorAction SilentlyContinue
$daemon = Start-Process -FilePath $Svc -ArgumentList '--console' `
    -RedirectStandardOutput $svcOut -RedirectStandardError (Join-Path $env:TEMP '292vpn-soak-svc.err.log') `
    -PassThru

$failed = $false
try {
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 250
        $r = Invoke-Ctl @('status')
        if (-not $r.Hanged -and $r.Code -eq 0) { break }
        if ($i -eq 39) { throw 'service never became ready' }
    }

    $snap = Get-Snapshot
    if ($snap.license.activated_at -eq $null) {
        throw 'device is not activated: connect would fail every cycle, soak would be meaningless'
    }
    if ($snap.nodes.Count -eq 0) {
        throw 'no nodes loaded: connect would fail every cycle, soak would be meaningless'
    }

    $baseline = @{
        ServiceRss = (Get-Process -Id $daemon.Id).WorkingSet64
        SingBox    = @(Get-Process sing-box -ErrorAction SilentlyContinue).Count
    }
    Write-Host ("baseline: rss={0:N1} MB, sing-box={1}, nodes={2}" -f `
        ($baseline.ServiceRss / 1MB), $baseline.SingBox, $snap.nodes.Count)

    $rssSamples = @()
    for ($i = 1; $i -le $Cycles; $i++) {
        $connect = Invoke-Ctl @('connect') -TimeoutSeconds $ConnectTimeoutSeconds
        if ($connect.Hanged) {
            Write-Host "[FAIL] cycle ${i}: connect hung" -ForegroundColor Red
            $failed = $true; break
        }

        # `connect` streams events until the daemon reports a terminal state, so
        # it exits on its own. Verify the state actually reached Connected.
        $snap = Get-Snapshot
        if ($snap.state -ne 'connected') {
            Write-Host "[FAIL] cycle ${i}: state '$($snap.state)' after connect, error: $($snap.last_error)" -ForegroundColor Red
            $failed = $true; break
        }

        $disconnect = Invoke-Ctl @('disconnect')
        if ($disconnect.Hanged -or $disconnect.Code -ne 0) {
            Write-Host "[FAIL] cycle ${i}: disconnect: $($disconnect.Err)" -ForegroundColor Red
            $failed = $true; break
        }

        Start-Sleep -Seconds $SettleSeconds
        $snap = Get-Snapshot
        if ($snap.state -ne 'idle') {
            Write-Host "[FAIL] cycle ${i}: state '$($snap.state)' after disconnect" -ForegroundColor Red
            $failed = $true; break
        }

        # Leak checks every 10 cycles: a stray sing-box or a growing RSS is the
        # failure this test exists to find.
        if ($i % 10 -eq 0) {
            $singbox = @(Get-Process sing-box -ErrorAction SilentlyContinue).Count
            $rss = (Get-Process -Id $daemon.Id).WorkingSet64
            $rssSamples += $rss
            if ($singbox -ne 0) {
                Write-Host "[FAIL] cycle $i`: $singbox sing-box process(es) still alive" -ForegroundColor Red
                $failed = $true; break
            }
            Write-Host ("cycle {0}/{1}: ok, rss={2:N1} MB" -f $i, $Cycles, ($rss / 1MB))
        }
    }

    if (-not $failed) {
        # Growth over 100 cycles should be modest; 2x the baseline is a real leak,
        # not allocator noise.
        $finalRss = (Get-Process -Id $daemon.Id).WorkingSet64
        $growth = $finalRss / $baseline.ServiceRss
        if ($growth -gt 2.0) {
            Write-Host ("[FAIL] rss grew {0:N2}x ({1:N1} MB -> {2:N1} MB)" -f `
                $growth, ($baseline.ServiceRss / 1MB), ($finalRss / 1MB)) -ForegroundColor Red
            $failed = $true
        }
        if (@(Get-Process 292vpnctl -ErrorAction SilentlyContinue).Count -gt 0) {
            Write-Host '[FAIL] leftover 292vpnctl processes' -ForegroundColor Red
            $failed = $true
        }
    }
}
finally {
    Get-Process 292vpnctl -ErrorAction SilentlyContinue | Stop-Process -Force
    if ($daemon -and -not $daemon.HasExited) { Stop-Process -Id $daemon.Id -Force }
    Get-Process sing-box -ErrorAction SilentlyContinue | Stop-Process -Force
}

if ($failed) {
    Write-Host "`n--- daemon log ---"
    Get-Content $svcOut -Tail 40 -ErrorAction SilentlyContinue
    exit 1
}

Write-Host "[OK] soak: $Cycles connect/disconnect cycles, no leaked process" -ForegroundColor Green
