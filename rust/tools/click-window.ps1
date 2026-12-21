# Click inside the running UI window, for screenshots of screens that only the
# UI itself can reach (no IPC command switches screens).
#
#   pwsh tools/click-window.ps1 -X 262 -Y 30
#
# Coordinates are relative to the window's top-left corner, so a screenshot of
# the same size can be used directly to pick them.
param(
    [string]$ProcessName = "292vpn-ui",
    [int]$X = 0,
    [int]$Y = 0
)

. (Join-Path $PSScriptRoot "window-common.ps1")

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class VpnClick {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(
        uint flags, uint dx, uint dy, uint data, UIntPtr extra);
}
"@

try {
    $handle = Get-VpnWindowHandle -ProcessName $ProcessName
} catch {
    Write-Error $_.Exception.Message
    exit 1
}

$rect = Get-VpnWindowRect -Handle $handle
$absX = $rect.Left + $X
$absY = $rect.Top + $Y
[void][VpnClick]::SetCursorPos($absX, $absY)
Start-Sleep -Milliseconds 150
# LEFTDOWN | LEFTUP
[VpnClick]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
Start-Sleep -Milliseconds 60
[VpnClick]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
Start-Sleep -Milliseconds 500

Write-Output ("[OK] clicked {0},{1} at {2},{3}" -f $X, $Y, $absX, $absY)
