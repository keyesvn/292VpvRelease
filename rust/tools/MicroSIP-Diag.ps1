<#
.SYNOPSIS
  292VPN MicroSIP / SIP Diagnostic Tool (danh rieng cho may khach UAE).
  Doc cau hinh MicroSIP, trang thai 292VPN, log sing-box, va test truc tiep
  DNS + SIP OPTIONS (UDP/TCP/TLS) + STUN qua TUN/Proxy/Direct de chi ra chinh xac
  nguyen nhan MicroSIP khong dang ky duoc may chu SIP.
#>
[CmdletBinding()]
param(
    [string]$SipServer = "",
    [int]$SipPort = 0,
    [string]$Transport = "",
    [switch]$NoRedact
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$outDir = Join-Path ([Environment]::GetFolderPath("MyDocuments")) "292VPN-MicroSIP-Diag"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$reportPath = Join-Path $outDir "microsip-diag-$stamp.txt"

$script:Report = New-Object System.Collections.Generic.List[string]
function Log {
    param([string]$Text = "", [ConsoleColor]$Color = [ConsoleColor]::Gray)
    $script:Report.Add($Text)
    if ($Color -eq [ConsoleColor]::Gray) {
        Write-Host $Text
    } else {
        Write-Host $Text -ForegroundColor $Color
    }
}
function Section([string]$Title) {
    Log ""
    Log ("=" * 72) Cyan
    Log "  $Title" Cyan
    Log ("=" * 72) Cyan
}

function Redact-Secret([string]$Key, [string]$Val) {
    if ($NoRedact) { return $Val }
    if ($Key -match '(?i)pass|pwd|secret|token|authID|username') {
        if ([string]::IsNullOrEmpty($Val)) { return "" }
        if ($Val.Length -le 3) { return "***" }
        return ($Val.Substring(0, 2) + ("*" * [Math]::Min(8, $Val.Length - 2)))
    }
    return $Val
}

function Parse-Ini([string]$Path) {
    $data = @{}
    $section = ""
    foreach ($line in (Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue)) {
        $t = $line.Trim()
        if ($t -eq "" -or $t.StartsWith(";") -or $t.StartsWith("#")) { continue }
        if ($t.StartsWith("[") -and $t.EndsWith("]")) {
            $section = $t.Substring(1, $t.Length - 2)
            if (-not $data.ContainsKey($section)) { $data[$section] = [ordered]@{} }
            continue
        }
        $eq = $t.IndexOf("=")
        if ($eq -gt 0) {
            $k = $t.Substring(0, $eq).Trim()
            $v = $t.Substring($eq + 1).Trim()
            if (-not $data.ContainsKey($section)) { $data[$section] = [ordered]@{} }
            $data[$section][$k] = $v
        }
    }
    return $data
}

function Split-HostPort([string]$Raw, [int]$DefaultPort) {
    $s = ($Raw -replace '^sip:|^sips:', '').Trim()
    # Strip ;transport=... or parameters
    if ($s -match '^([^;]+)') { $s = $Matches[1] }
    # Strip user@
    if ($s.Contains("@")) { $s = $s.Split("@")[-1] }
    if ($s -match '^\[([^\]]+)\]:(\d+)$') {
        return @{ Host = $Matches[1]; Port = [int]$Matches[2] }
    }
    if ($s -match '^([^:]+):(\d+)$') {
        return @{ Host = $Matches[1]; Port = [int]$Matches[2] }
    }
    return @{ Host = $s; Port = $DefaultPort }
}

function Test-UdpSipOptions {
    param([string]$TargetIp, [int]$Port, [string]$Domain, [int]$TimeoutMs = 4000)
    $branch = "z9hG4bK" + ([Guid]::NewGuid().ToString("N").Substring(0, 12))
    $callId = [Guid]::NewGuid().ToString("N").Substring(0, 16)
    $tag = [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $udp = $null
    try {
        $udp = New-Object System.Net.Sockets.UdpClient(0)
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Connect($TargetIp, $Port)
        $localEp = [System.Net.IPEndPoint]$udp.Client.LocalEndPoint
        $req = "OPTIONS sip:$Domain`:$Port SIP/2.0`r`n" +
               "Via: SIP/2.0/UDP $($localEp.Address):$($localEp.Port);rport;branch=$branch`r`n" +
               "Max-Forwards: 70`r`n" +
               "From: <sip:diag@$Domain>;tag=$tag`r`n" +
               "To: <sip:$Domain>`r`n" +
               "Call-ID: $callId@$($localEp.Address)`r`n" +
               "CSeq: 1 OPTIONS`r`n" +
               "User-Agent: 292VPN-MicroSIP-Diag/1.0`r`n" +
               "Accept: application/sdp`r`n" +
               "Content-Length: 0`r`n`r`n"
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($req)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        [void]$udp.Send($bytes, $bytes.Length)
        $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $respBytes = $udp.Receive([ref]$remote)
        $sw.Stop()
        $resp = [System.Text.Encoding]::ASCII.GetString($respBytes)
        $firstLine = ($resp -split "`r?`n")[0]
        $viaLine = (($resp -split "`r?`n") | Where-Object { $_ -match '^Via:' } | Select-Object -First 1)
        return [pscustomobject]@{
            Ok = $true
            RttMs = $sw.ElapsedMilliseconds
            StatusLine = $firstLine
            Via = $viaLine
            Local = "$($localEp.Address):$($localEp.Port)"
            Remote = "$($remote.Address):$($remote.Port)"
            Error = ""
        }
    } catch {
        return [pscustomobject]@{
            Ok = $false
            RttMs = -1
            StatusLine = ""
            Via = ""
            Local = ""
            Remote = "${TargetIp}:${Port}"
            Error = $_.Exception.Message
        }
    } finally {
        if ($udp) { $udp.Close() }
    }
}

function Test-TcpSipOptions {
    param([string]$TargetIp, [int]$Port, [string]$Domain, [bool]$UseTls = $false, [int]$TimeoutMs = 5000)
    $branch = "z9hG4bK" + ([Guid]::NewGuid().ToString("N").Substring(0, 12))
    $callId = [Guid]::NewGuid().ToString("N").Substring(0, 16)
    $tag = [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $tcp = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $ar = $tcp.BeginConnect($TargetIp, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $tcp.Close()
            return [pscustomobject]@{ Ok = $false; Stage = "TCP-Connect"; RttMs = -1; StatusLine = ""; Error = "Timeout (${TimeoutMs}ms)" }
        }
        $tcp.EndConnect($ar)
        $tcpMs = $sw.ElapsedMilliseconds
        $localEp = [System.Net.IPEndPoint]$tcp.Client.LocalEndPoint
        $stream = $tcp.GetStream()
        $stream.ReadTimeout = $TimeoutMs
        $stream.WriteTimeout = $TimeoutMs

        $proto = "TCP"
        if ($UseTls) {
            $proto = "TLS"
            $ssl = New-Object System.Net.Security.SslStream($stream, $false, { $true })
            $ssl.AuthenticateAsClient($Domain)
            $stream = $ssl
        }
        $req = "OPTIONS sip:$Domain`:$Port SIP/2.0`r`n" +
               "Via: SIP/2.0/$proto $($localEp.Address):$($localEp.Port);rport;branch=$branch`r`n" +
               "Max-Forwards: 70`r`n" +
               "From: <sip:diag@$Domain>;tag=$tag`r`n" +
               "To: <sip:$Domain>`r`n" +
               "Call-ID: $callId@$($localEp.Address)`r`n" +
               "CSeq: 1 OPTIONS`r`n" +
               "User-Agent: 292VPN-MicroSIP-Diag/1.0`r`n" +
               "Content-Length: 0`r`n`r`n"
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($req)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        $buf = New-Object byte[] 4096
        $n = $stream.Read($buf, 0, $buf.Length)
        $sw.Stop()
        if ($n -le 0) {
            return [pscustomobject]@{ Ok = $false; Stage = "SIP-Read"; RttMs = $tcpMs; StatusLine = ""; Error = "TCP mo duoc (${tcpMs}ms) nhung server dong ket noi / khong tra SIP" }
        }
        $resp = [System.Text.Encoding]::ASCII.GetString($buf, 0, $n)
        $firstLine = ($resp -split "`r?`n")[0]
        return [pscustomobject]@{ Ok = $true; Stage = "OK"; RttMs = $sw.ElapsedMilliseconds; TcpMs = $tcpMs; StatusLine = $firstLine; Error = "" }
    } catch {
        return [pscustomobject]@{ Ok = $false; Stage = "Connect/IO"; RttMs = -1; StatusLine = ""; Error = $_.Exception.Message }
    } finally {
        if ($tcp) { $tcp.Close() }
    }
}

function Test-Socks5UdpAssociate {
    param([string]$SocksHost = "127.0.0.1", [int]$SocksPort = 2080, [string]$TargetIp, [int]$TargetPort, [string]$Domain, [int]$TimeoutMs = 4000)
    $tcp = $null
    $udp = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($SocksHost, $SocksPort, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(2000, $false)) {
            return [pscustomobject]@{ Ok = $false; Error = "Khong ket noi duoc SOCKS5 ${SocksHost}:${SocksPort}" }
        }
        $tcp.EndConnect($ar)
        $s = $tcp.GetStream()
        $s.ReadTimeout = $TimeoutMs
        $s.Write([byte[]]@(5, 1, 0), 0, 3)
        $greet = New-Object byte[] 2
        if ($s.Read($greet, 0, 2) -ne 2 -or $greet[0] -ne 5 -or $greet[1] -ne 0) {
            return [pscustomobject]@{ Ok = $false; Error = "SOCKS5 handshake that bai" }
        }
        # UDP ASSOCIATE 0.0.0.0:0
        $s.Write([byte[]]@(5, 3, 0, 1, 0, 0, 0, 0, 0, 0), 0, 10)
        $rep = New-Object byte[] 10
        $n = $s.Read($rep, 0, 10)
        if ($n -lt 10 -or $rep[1] -ne 0) {
            return [pscustomobject]@{ Ok = $false; Error = "SOCKS5 UDP ASSOCIATE bi tu choi (rep=$($rep[1]))" }
        }
        $relayIp = [System.Net.IPAddress]::new([byte[]]@($rep[4], $rep[5], $rep[6], $rep[7]))
        if ($relayIp.Equals([System.Net.IPAddress]::Any)) { $relayIp = [System.Net.IPAddress]::Loopback }
        $relayPort = ([int]$rep[8] -shl 8) -bor [int]$rep[9]

        $udp = New-Object System.Net.Sockets.UdpClient(0)
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $ipBytes = ([System.Net.IPAddress]::Parse($TargetIp)).GetAddressBytes()
        $branch = "z9hG4bK" + ([Guid]::NewGuid().ToString("N").Substring(0, 12))
        $callId = [Guid]::NewGuid().ToString("N").Substring(0, 16)
        $tag = [Guid]::NewGuid().ToString("N").Substring(0, 8)
        $sip = "OPTIONS sip:$Domain`:$TargetPort SIP/2.0`r`n" +
               "Via: SIP/2.0/UDP 127.0.0.1:5060;rport;branch=$branch`r`n" +
               "Max-Forwards: 70`r`n" +
               "From: <sip:diag@$Domain>;tag=$tag`r`n" +
               "To: <sip:$Domain>`r`n" +
               "Call-ID: $callId@socks5`r`n" +
               "CSeq: 1 OPTIONS`r`n" +
               "User-Agent: 292VPN-MicroSIP-Diag/1.0`r`n" +
               "Content-Length: 0`r`n`r`n"
        $payload = [System.Text.Encoding]::ASCII.GetBytes($sip)
        $hdr = [byte[]]@(0, 0, 0, 1, $ipBytes[0], $ipBytes[1], $ipBytes[2], $ipBytes[3], [byte](($TargetPort -shr 8) -band 0xFF), [byte]($TargetPort -band 0xFF))
        $pkt = New-Object byte[] ($hdr.Length + $payload.Length)
        [Array]::Copy($hdr, 0, $pkt, 0, $hdr.Length)
        [Array]::Copy($payload, 0, $pkt, $hdr.Length, $payload.Length)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        [void]$udp.Send($pkt, $pkt.Length, $relayIp.ToString(), $relayPort)
        $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $r = $udp.Receive([ref]$remote)
        $sw.Stop()
        $body = [System.Text.Encoding]::ASCII.GetString($r, 10, $r.Length - 10)
        $firstLine = ($body -split "`r?`n")[0]
        return [pscustomobject]@{ Ok = $true; RttMs = $sw.ElapsedMilliseconds; Relay = "${relayIp}:${relayPort}"; StatusLine = $firstLine; Error = "" }
    } catch {
        return [pscustomobject]@{ Ok = $false; RttMs = -1; Relay = ""; StatusLine = ""; Error = $_.Exception.Message }
    } finally {
        if ($udp) { $udp.Close() }
        if ($tcp) { $tcp.Close() }
    }
}

function Test-StunBinding {
    param([string]$StunHost = "stun.l.google.com", [int]$StunPort = 19302, [int]$TimeoutMs = 3000)
    $udp = $null
    try {
        $ips = [System.Net.Dns]::GetHostAddresses($StunHost) | Where-Object { $_.AddressFamily -eq "InterNetwork" }
        if (-not $ips) { return [pscustomobject]@{ Ok = $false; Error = "Khong phan giai duoc $StunHost" } }
        $ip = $ips[0].IPAddressToString
        $udp = New-Object System.Net.Sockets.UdpClient(0)
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $req = New-Object byte[] 20
        $req[0] = 0x00; $req[1] = 0x01 # Binding Request
        $req[2] = 0x00; $req[3] = 0x00 # Length 0
        $req[4] = 0x21; $req[5] = 0x12; $req[6] = 0xA4; $req[7] = 0x42 # Magic Cookie
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $tx = New-Object byte[] 12
        $rng.GetBytes($tx)
        [Array]::Copy($tx, 0, $req, 8, 12)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        [void]$udp.Send($req, $req.Length, $ip, $StunPort)
        $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$remote)
        $sw.Stop()
        # Parse XOR-MAPPED-ADDRESS (0x0020) or MAPPED-ADDRESS (0x0001)
        $mapped = ""
        $off = 20
        while ($off + 4 -le $resp.Length) {
            $atype = ([int]$resp[$off] -shl 8) -bor $resp[$off + 1]
            $alen = ([int]$resp[$off + 2] -shl 8) -bor $resp[$off + 3]
            $off += 4
            if ($off + $alen -gt $resp.Length) { break }
            if ($atype -eq 0x0020 -and $alen -ge 8 -and $resp[$off + 1] -eq 1) {
                $p = (([int]$resp[$off + 2] -shl 8) -bor $resp[$off + 3]) -bxor 0x2112
                $b0 = $resp[$off + 4] -bxor 0x21
                $b1 = $resp[$off + 5] -bxor 0x12
                $b2 = $resp[$off + 6] -bxor 0xA4
                $b3 = $resp[$off + 7] -bxor 0x42
                $mapped = "$b0.$b1.$b2.$b3`:$p"
                break
            } elseif ($atype -eq 0x0001 -and $alen -ge 8 -and $resp[$off + 1] -eq 1) {
                $p = ([int]$resp[$off + 2] -shl 8) -bor $resp[$off + 3]
                $mapped = "$($resp[$off+4]).$($resp[$off+5]).$($resp[$off+6]).$($resp[$off+7])`:$p"
            }
            $pad = (4 - ($alen % 4)) % 4
            $off += $alen + $pad
        }
        return [pscustomobject]@{ Ok = $true; RttMs = $sw.ElapsedMilliseconds; Server = "${ip}:${StunPort}"; MappedAddress = $mapped; Error = "" }
    } catch {
        return [pscustomobject]@{ Ok = $false; RttMs = -1; Server = "${StunHost}:${StunPort}"; MappedAddress = ""; Error = $_.Exception.Message }
    } finally {
        if ($udp) { $udp.Close() }
    }
}

# =========================================================================
Section "1. THONG TIN MAY & THOI GIAN"
Log "Thoi gian : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
Log "May       : $env:COMPUTERNAME | User: $env:USERNAME"
Log "OS        : $([Environment]::OSVersion.VersionString)"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Log "Quyen     : $(if ($isAdmin) { 'Administrator' } else { 'User thuong (chay Run as Admin de doc them log service)' })"
Log "Bao cao   : $reportPath"

# =========================================================================
Section "2. TRANG THAI 292VPN & MANG HIEN TAI"
$ctlCandidates = @(
    "C:\Program Files\292VPN\292vpnctl.exe",
    "C:\Program Files (x86)\292VPN\292vpnctl.exe",
    (Join-Path $PSScriptRoot "..\292vpnctl.exe")
)
$ctlPath = $ctlCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
$vpnLocalPort = 2080
$vpnMode = ""
$vpnTun = $null
$vpnState = ""

if ($ctlPath) {
    Log "Tim thay 292vpnctl: $ctlPath" Green
    try {
        $statusJson = & $ctlPath status 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0 -and $statusJson.Trim().StartsWith("{")) {
            $snap = $statusJson | ConvertFrom-Json
            $vpnState = $snap.state
            $vpnMode = $snap.settings.mode
            $vpnTun = $snap.settings.tun
            if ($snap.settings.local_port) { $vpnLocalPort = [int]$snap.settings.local_port }
            Log "  State        : $($snap.state)"
            Log "  Selected node: $($snap.selected_node)"
            Log "  Route mode   : $($snap.settings.mode)"
            Log "  TUN enabled  : $($snap.settings.tun)"
            Log "  Local port   : $vpnLocalPort"
            if ($snap.settings.apps) {
                $appList = ($snap.settings.apps | ForEach-Object {
                    if ($_ -is [string]) { $_ }
                    elseif ($_.process) { $_.process }
                    elseif ($_.exe) { $_.exe }
                    elseif ($_.name) { $_.name }
                    elseif ($_.path) { $_.path }
                    else { ($_ | ConvertTo-Json -Compress) }
                }) -join ', '
                Log "  Apps list    : $appList"
            }
            if ($snap.last_error) { Log "  Last error   : $($snap.last_error)" Yellow }
        } else {
            Log "  292vpnctl status tra ve loi: $($statusJson.Trim())" Yellow
        }
    } catch {
        Log "  Khong doc duoc status: $($_.Exception.Message)" Yellow
    }
} else {
    Log "Khong tim thay 292vpnctl.exe o vi tri mac dinh." Yellow
}

Log ""
Log "Network Adapters (Up / 292vpn):"
Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" -or $_.Name -match '292vpn|wintun|sing' } | ForEach-Object {
    $ip = (Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
    $dns = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ","
    Log ("  [{0}] {1} ({2}) | Status={3} | IP={4} | DNS={5}" -f $_.ifIndex, $_.Name, $_.InterfaceDescription, $_.Status, $ip, $dns)
}

Log ""
Log "Default Routes (0.0.0.0/0):"
Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Sort-Object RouteMetric | ForEach-Object {
    Log ("  ifIndex={0} ({1}) NextHop={2} RouteMetric={3} IfMetric={4}" -f $_.ifIndex, $_.InterfaceAlias, $_.NextHop, $_.RouteMetric, $_.InterfaceMetric)
}

Log ""
Log "Public IP (HTTPS via VPN/Route hien tai):"
try {
    $ipInfo = Invoke-RestMethod -Uri "https://ipinfo.io/json" -TimeoutSec 6
    Log ("  IP={0} | City={1} | Country={2} | Org={3}" -f $ipInfo.ip, $ipInfo.city, $ipInfo.country, $ipInfo.org) Green
} catch {
    try {
        $ipOnly = (Invoke-WebRequest -Uri "https://api.ipify.org" -UseBasicParsing -TimeoutSec 6).Content.Trim()
        Log "  IP=$ipOnly" Green
    } catch {
        Log "  Khong kiem tra duoc Public IP: $($_.Exception.Message)" Yellow
    }
}

Log ""
Log "STUN UDP test (kiem tra UDP co di qua tunnel / bi chan khong):"
$stunRes = Test-StunBinding -StunHost "stun.l.google.com" -StunPort 19302
if ($stunRes.Ok) {
    Log ("  [OK] STUN {0} -> Mapped={1} ({2} ms)" -f $stunRes.Server, $stunRes.MappedAddress, $stunRes.RttMs) Green
} else {
    Log ("  [FAIL] STUN {0} -> {1}" -f $stunRes.Server, $stunRes.Error) Red
}

# =========================================================================
Section "3. PHAT HIEN TIEN TRINH & CAU HINH MICROSIP"
$microProcs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'microsip|zoiper|linphone|3cx|bria|phoner' }
if ($microProcs) {
    foreach ($p in $microProcs) {
        $path = ""
        try { $path = $p.Path } catch {}
        Log ("  Dang chay: {0} (PID={1}) Path={2}" -f $p.ProcessName, $p.Id, $path) Green
    }
} else {
    Log "  Khong thay MicroSIP dang chay luc nay." Yellow
}

$iniCandidates = New-Object System.Collections.Generic.List[string]
foreach ($p in @(
    (Join-Path $env:APPDATA "MicroSIP\MicroSIP.ini"),
    (Join-Path $env:LOCALAPPDATA "MicroSIP\MicroSIP.ini"),
    "C:\Program Files\MicroSIP\MicroSIP.ini",
    "C:\Program Files (x86)\MicroSIP\MicroSIP.ini"
)) {
    if (Test-Path $p) { $iniCandidates.Add($p) }
}
foreach ($p in $microProcs) {
    try {
        if ($p.Path) {
            $dir = Split-Path -Parent $p.Path
            $cand = Join-Path $dir "MicroSIP.ini"
            if ((Test-Path $cand) -and -not $iniCandidates.Contains($cand)) { $iniCandidates.Add($cand) }
        }
    } catch {}
}

$targets = New-Object System.Collections.Generic.List[object]

if ($iniCandidates.Count -gt 0) {
    foreach ($iniPath in $iniCandidates) {
        Log "Doc cau hinh: $iniPath" Green
        $ini = Parse-Ini $iniPath
        if ($ini.ContainsKey("Settings")) {
            $s = $ini["Settings"]
            foreach ($k in @("accountId", "singleMode", "enableLog", "sourcePort", "dnsSrv", "STUN", "enableSTUN", "rport", "enableLocalAccount", "disableSessionTimer")) {
                if ($s.Contains($k)) { Log ("  [Settings] {0} = {1}" -f $k, $s[$k]) }
            }
        }
        foreach ($sec in ($ini.Keys | Where-Object { $_ -match '^Account\d+$' } | Sort-Object)) {
            $a = $ini[$sec]
            Log "  [$sec]"
            foreach ($k in @("label", "server", "proxy", "domain", "username", "authID", "transport", "publicAddr", "SRTP", "ICE", "allowRewrite", "disableSessionTimer", "publish", "registerRefresh")) {
                if ($a.Contains($k) -and $a[$k] -ne "") {
                    Log ("    {0} = {1}" -f $k, (Redact-Secret $k $a[$k]))
                }
            }
            $rawHost = if ($a.Contains("proxy") -and $a["proxy"] -ne "") { $a["proxy"] } elseif ($a.Contains("server") -and $a["server"] -ne "") { $a["server"] } elseif ($a.Contains("domain")) { $a["domain"] } else { "" }
            if ($rawHost) {
                $tr = if ($a.Contains("transport")) { $a["transport"] } else { "udp" }
                $defPort = if ($tr -match '(?i)tls') { 5061 } else { 5060 }
                $hp = Split-HostPort $rawHost $defPort
                $dom = if ($a.Contains("domain") -and $a["domain"] -ne "") { (Split-HostPort $a["domain"] $defPort).Host } else { $hp.Host }
                $targets.Add([pscustomobject]@{
                    Source = "$iniPath [$sec]"
                    Host = $hp.Host
                    Port = $hp.Port
                    Domain = $dom
                    Transport = if ($tr) { $tr.ToLower() } else { "udp" }
                    Proxy = if ($a.Contains("proxy")) { $a["proxy"] } else { "" }
                    Server = if ($a.Contains("server")) { $a["server"] } else { "" }
                    Stun = if ($ini.ContainsKey("Settings") -and $ini["Settings"].Contains("STUN")) { $ini["Settings"]["STUN"] } else { "" }
                })
            }
        }
    }
} else {
    Log "Khong tim thay file MicroSIP.ini tu dong." Yellow
}

# MicroSIP log (neu co bat enableLog=1)
foreach ($logCand in @(
    (Join-Path $env:LOCALAPPDATA "MicroSIP\MicroSIP_log.txt"),
    (Join-Path $env:APPDATA "MicroSIP\MicroSIP_log.txt")
)) {
    if (Test-Path $logCand) {
        Log ""
        Log "Tim thay MicroSIP_log.txt ($logCand) - 40 dong cuoi:" Green
        Get-Content -LiteralPath $logCand -Tail 40 -ErrorAction SilentlyContinue | ForEach-Object { Log "  $_" }
    }
}

# Cho phep nhap tay neu khong doc duoc hoac muon override
if ($SipServer -ne "") {
    $defP = if ($Transport -match '(?i)tls') { 5061 } else { 5060 }
    $hp = Split-HostPort $SipServer $defP
    if ($SipPort -gt 0) { $hp.Port = $SipPort }
    $targets.Insert(0, [pscustomobject]@{
        Source = "CLI parameter"
        Host = $hp.Host
        Port = $hp.Port
        Domain = $hp.Host
        Transport = if ($Transport) { $Transport.ToLower() } else { "udp" }
        Proxy = ""
        Server = $SipServer
        Stun = ""
    })
} elseif ($targets.Count -eq 0) {
    Write-Host ""
    $manual = Read-Host "Nhap dia chi may chu SIP trong MicroSIP (vd: sip.example.com hoac 1.2.3.4:5060, Enter de bo qua)"
    if ($manual -and $manual.Trim() -ne "") {
        $hp = Split-HostPort $manual.Trim() 5060
        $targets.Add([pscustomobject]@{
            Source = "Nhap tay"
            Host = $hp.Host
            Port = $hp.Port
            Domain = $hp.Host
            Transport = "udp"
            Proxy = ""
            Server = $manual.Trim()
            Stun = ""
        })
    }
}

# =========================================================================
Section "4. KIEM THU KET NOI TOI MAY CHU SIP (DNS / UDP / TCP / TLS / SOCKS5)"
$findings = New-Object System.Collections.Generic.List[string]

foreach ($t in $targets) {
    Log ""
    Log ("--- Muc tieu: {0}:{1} (domain={2}, transport={3}, nguon={4}) ---" -f $t.Host, $t.Port, $t.Domain, $t.Transport, $t.Source) White

    # 4.1 DNS A & SRV
    $resolvedIps = New-Object System.Collections.Generic.List[string]
    $parsedIp = $null
    if ([System.Net.IPAddress]::TryParse($t.Host, [ref]$parsedIp)) {
        $resolvedIps.Add($parsedIp.IPAddressToString)
        Log "  [DNS] La dia chi IP truc tiep: $($parsedIp.IPAddressToString)"
        if ($parsedIp.IPAddressToString -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)') {
            $findings.Add("CANH BAO: SIP server $($t.Host) la IP PRIVATE -> sing-box rule 'ip_is_private -> direct-out' dang day thang ra mang noi bo khong qua VPN!")
            Log "  [!] IP PRIVATE: sing-box dang route 'ip_is_private -> direct-out'!" Red
        }
    } else {
        try {
            $aRecs = Resolve-DnsName -Name $t.Host -Type A -ErrorAction Stop | Where-Object { $_.QueryType -eq "A" }
            foreach ($r in $aRecs) {
                $resolvedIps.Add($r.IPAddress)
                Log "  [DNS A] $($t.Host) -> $($r.IPAddress)" Green
            }
        } catch {
            Log "  [DNS A] THAT BAI: $($_.Exception.Message)" Red
            $findings.Add("DNS A cho '$($t.Host)' that bai: $($_.Exception.Message)")
        }
        foreach ($srvName in @("_sip._udp.$($t.Host)", "_sip._tcp.$($t.Host)", "_sips._tcp.$($t.Host)")) {
            try {
                $srvs = Resolve-DnsName -Name $srvName -Type SRV -ErrorAction Stop | Where-Object { $_.QueryType -eq "SRV" }
                foreach ($s in $srvs) {
                    Log ("  [DNS SRV] {0} -> {1}:{2} (prio={3})" -f $srvName, $s.NameTarget, $s.Port, $s.Priority) Green
                }
            } catch {
                Log "  [DNS SRV] $srvName -> (khong co / timeout)"
            }
        }
        # Kiem tra DNS doc lap qua 1.1.1.1 de phat hien DNS poison
        try {
            $cfRecs = Resolve-DnsName -Name $t.Host -Type A -Server 1.1.1.1 -ErrorAction Stop | Where-Object { $_.QueryType -eq "A" }
            $cfIps = ($cfRecs | ForEach-Object { $_.IPAddress }) -join ", "
            Log "  [DNS @1.1.1.1] $($t.Host) -> $cfIps"
            if ($resolvedIps.Count -gt 0 -and $cfIps -and ($resolvedIps[0] -notin ($cfRecs.IPAddress))) {
                $findings.Add("DNS khac nhau giua he thong ($($resolvedIps -join ',')) va 1.1.1.1 ($cfIps) -> kha nang DNS leak/poison!")
            }
        } catch {
            Log "  [DNS @1.1.1.1] Khong hoi truc tiep duoc 1.1.1.1:53 ($($_.Exception.Message))"
        }
    }

    if ($resolvedIps.Count -eq 0) {
        Log "  Bo qua test SIP vi khong phan giai duoc IP." Red
        continue
    }

    $targetIp = $resolvedIps[0]

    # Route ma Windows chon cho IP nay
    try {
        $rt = Find-NetRoute -RemoteIPAddress $targetIp -ErrorAction Stop | Select-Object -First 1
        Log ("  [ROUTE] IP={0} -> Interface={1} (ifIndex={2}) NextHop={3}" -f $targetIp, $rt.InterfaceAlias, $rt.InterfaceIndex, $rt.NextHop)
        if ($vpnState -eq "connected" -and $vpnTun -eq $true -and $rt.InterfaceAlias -notmatch '292vpn|wintun|sing') {
            $findings.Add("Route toi SIP server $targetIp dang di qua '$($rt.InterfaceAlias)' thay vi giao dien TUN 292vpn-tun!")
        }
    } catch {
        Log "  [ROUTE] Khong tra duoc Find-NetRoute: $($_.Exception.Message)"
    }

    # 4.2 SIP OPTIONS UDP qua TUN/OS route
    $udpRes = Test-UdpSipOptions -TargetIp $targetIp -Port $t.Port -Domain $t.Domain
    if ($udpRes.Ok) {
        Log ("  [SIP UDP {0}:{1}] OK ({2} ms) -> {3}" -f $targetIp, $t.Port, $udpRes.RttMs, $udpRes.StatusLine) Green
        if ($udpRes.Via) { Log "    $($udpRes.Via)" }
    } else {
        Log ("  [SIP UDP {0}:{1}] FAIL -> {2}" -f $targetIp, $t.Port, $udpRes.Error) Red
        $findings.Add("SIP OPTIONS UDP toi ${targetIp}:$($t.Port) that bai: $($udpRes.Error)")
    }

    # 4.3 SIP OPTIONS TCP qua TUN/OS route
    $tcpRes = Test-TcpSipOptions -TargetIp $targetIp -Port $t.Port -Domain $t.Domain -UseTls $false
    if ($tcpRes.Ok) {
        Log ("  [SIP TCP {0}:{1}] OK ({2} ms) -> {3}" -f $targetIp, $t.Port, $tcpRes.RttMs, $tcpRes.StatusLine) Green
    } else {
        Log ("  [SIP TCP {0}:{1}] FAIL [{2}] -> {3}" -f $targetIp, $t.Port, $tcpRes.Stage, $tcpRes.Error) Yellow
    }

    # 4.4 SIP TLS 5061 (hoac port chi dinh neu transport=tls)
    $tlsPort = if ($t.Transport -eq "tls") { $t.Port } else { 5061 }
    $tlsRes = Test-TcpSipOptions -TargetIp $targetIp -Port $tlsPort -Domain $t.Domain -UseTls $true
    if ($tlsRes.Ok) {
        Log ("  [SIP TLS {0}:{1}] OK ({2} ms) -> {3}" -f $targetIp, $tlsPort, $tlsRes.RttMs, $tlsRes.StatusLine) Green
    } else {
        Log ("  [SIP TLS {0}:{1}] FAIL [{2}] -> {3}" -f $targetIp, $tlsPort, $tlsRes.Stage, $tlsRes.Error) Yellow
    }

    # 4.5 Test truc tiep qua SOCKS5 local port cua sing-box (so sanh voi TUN)
    $socksUdp = Test-Socks5UdpAssociate -SocksPort $vpnLocalPort -TargetIp $targetIp -TargetPort $t.Port -Domain $t.Domain
    if ($socksUdp.Ok) {
        Log ("  [SOCKS5 UDP :{0} -> {1}:{2}] OK ({3} ms) -> {4}" -f $vpnLocalPort, $targetIp, $t.Port, $socksUdp.RttMs, $socksUdp.StatusLine) Green
        if (-not $udpRes.Ok) {
            $findings.Add("SOCKS5 UDP toi ${targetIp}:$($t.Port) THANH CONG nhung UDP qua TUN THAT BAI -> van de nam o routing TUN/find_process/Windows Firewall!")
        }
    } else {
        Log ("  [SOCKS5 UDP :{0} -> {1}:{2}] FAIL -> {3}" -f $vpnLocalPort, $targetIp, $t.Port, $socksUdp.Error) Red
        if ($vpnState -eq "connected" -and -not $udpRes.Ok) {
            $findings.Add("Ca TUN UDP lan SOCKS5 UDP deu FAIL toi ${targetIp}:$($t.Port) -> node VPN/ISP hoac SIP server dang chan IP node hoac UDP tunnel hong!")
        }
    }

    # 4.6 Neu MicroSIP co cau hinh STUN rieng
    if ($t.Stun -and $t.Stun.Trim() -ne "") {
        $shp = Split-HostPort $t.Stun 3478
        $sr = Test-StunBinding -StunHost $shp.Host -StunPort $shp.Port
        if ($sr.Ok) {
            Log ("  [MicroSIP STUN {0}:{1}] OK ({2} ms) Mapped={3}" -f $shp.Host, $shp.Port, $sr.RttMs, $sr.MappedAddress) Green
        } else {
            Log ("  [MicroSIP STUN {0}:{1}] FAIL -> {2}" -f $shp.Host, $shp.Port, $sr.Error) Yellow
        }
    }

    # Ket luan nhanh cho target nay
    if ($t.Port -notin @(5060, 5061)) {
        $findings.Add("SIP dung cong $($t.Port) (khac 5060/5061): phu thuoc vao sing-box khop ten tien trinh MicroSIP.exe.")
    }
    if ($udpRes.Ok -and -not $tcpRes.Ok -and $t.Transport -eq "tcp") {
        $findings.Add("MicroSIP dang chon transport=tcp nhung server chi tra loi UDP!")
    }
    if (-not $udpRes.Ok -and $tcpRes.Ok -and $t.Transport -eq "udp") {
        $findings.Add("Server tra loi TCP nhung UDP that bai -> thu doi Transport trong MicroSIP sang TCP (hoac TLS)!")
    }
}

# =========================================================================
Section "5. CHAN DOAN TU 292VPN ENGINE LOG (292vpnctl why)"
if ($ctlPath) {
    Log ">> 292vpnctl why microsip"
    $whyMicro = (& cmd.exe /c "`"$ctlPath`" why microsip 2>&1" | Out-String).Trim()
    Log $whyMicro

    Log ""
    Log ">> 292vpnctl why (tong quan cac tien trinh loi)"
    $whyAll = (& cmd.exe /c "`"$ctlPath`" why 2>&1" | Out-String).Trim()
    Log $whyAll
}

# Doc them dong lien quan microsip / 5060 / voip-out trong sing-box.log (neu co quyen Admin)
$sbLog = "C:\ProgramData\292VPN\logs\sing-box.log"
if (Test-Path $sbLog) {
    try {
        $matched = Get-Content -LiteralPath $sbLog -Tail 800 -ErrorAction Stop | Where-Object {
            $_ -match '(?i)microsip|voip-out|:5060|:5061|inbound/tun|socks|udp|ERROR|WARN'
        } | Select-Object -Last 60
        if ($matched) {
            Log ""
            Log "Trich doan sing-box.log (toi da 60 dong gan nhat lien quan MicroSIP/VoIP/loi):"
            foreach ($l in $matched) { Log "  $l" }
        }
    } catch {
        Log "Khong doc duoc $sbLog truc tiep (can Run as Administrator): $($_.Exception.Message)" Yellow
    }
}

# Kiem tra Windows Firewall co chan MicroSIP khong
Section "6. WINDOWS FIREWALL & PORT DANG MO CUA MICROSIP"
try {
    $fwRules = Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | Where-Object { $_.Program -match 'microsip' }
    if ($fwRules) {
        foreach ($f in $fwRules) {
            $r = Get-NetFirewallRule -AssociatedNetFirewallApplicationFilter $f -ErrorAction SilentlyContinue
            foreach ($rule in $r) {
                Log ("  Rule: {0} | Enabled={1} | Direction={2} | Action={3} | Program={4}" -f $rule.DisplayName, $rule.Enabled, $rule.Direction, $rule.Action, $f.Program)
                if ($rule.Enabled -eq "True" -and $rule.Action -eq "Block") {
                    $findings.Add("Windows Firewall dang BLOCK MicroSIP: $($rule.DisplayName)")
                }
            }
        }
    } else {
        Log "  Khong co Firewall rule rieng nao cho MicroSIP."
    }
} catch {
    Log "  Khong kiem tra duoc Firewall: $($_.Exception.Message)"
}

if ($microProcs) {
    $pids = $microProcs.Id
    Log "Socket dang mo cua MicroSIP:"
    Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -in $pids } | ForEach-Object {
        Log ("  UDP {0}:{1} (PID={2})" -f $_.LocalAddress, $_.LocalPort, $_.OwningProcess)
    }
    Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -in $pids } | ForEach-Object {
        Log ("  TCP {0}:{1} -> {2}:{3} [{4}] (PID={5})" -f $_.LocalAddress, $_.LocalPort, $_.RemoteAddress, $_.RemotePort, $_.State, $_.OwningProcess)
    }
}

# =========================================================================
Section "7. TOM TAT PHAT HIEN"
if ($vpnState -ne "" -and $vpnState -ne "connected") {
    $findings.Add("292VPN dang o trang thai '$vpnState' (chua connected).")
}
if ($vpnTun -eq $false) {
    $findings.Add("Che do TUN dang TAT (dang dung Proxy mode) -> MicroSIP khong tu di qua WinINet proxy, BAT BUOC bat TUN trong 292VPN!")
}
if ($findings.Count -eq 0) {
    Log "Khong phat hien loi ha tang ro rang trong bai test tu dong. Gui file bao cao nay cho ky thuat de xem chi tiet SIP response & sing-box log." Green
} else {
    foreach ($f in $findings) {
        Log "  * $f" Yellow
    }
}

[System.IO.File]::WriteAllLines($reportPath, $script:Report, [System.Text.UTF8Encoding]::new($false))
Log ""
Log "Da luu bao cao day du tai: $reportPath" Green
Log "Vui long gui file .txt nay cho ky thuat." Green
