# Capture the 292VPN window to PNG for visual verification of the UI.
#
# The UI is a rounded, borderless window with a transparent margin; a screenshot
# is the only way to confirm the frame, the theme and the layout actually
# rasterise as intended. Slint draws through OpenGL (femtovg), so PrintWindow
# returns nothing useful and the capture must come from the screen.
#
#   powershell -File tools/capture-window.ps1 -ProcessName 292vpn-ui -Out shot.png
param(
    [string]$ProcessName = "292vpn-ui",
    [string]$Out = "shot.png",
    [int]$WaitSeconds = 2
)

Add-Type -AssemblyName System.Drawing
. (Join-Path $PSScriptRoot "window-common.ps1")

try {
    $handle = Get-VpnWindowHandle -ProcessName $ProcessName
} catch {
    Write-Error $_.Exception.Message
    exit 1
}

# Give the renderer a frame or two after the raise before reading pixels.
Start-Sleep -Seconds $WaitSeconds

$rect = Get-VpnWindowRect -Handle $handle
$width = $rect.Right - $rect.Left
$height = $rect.Bottom - $rect.Top
if ($width -le 0 -or $height -le 0) { Write-Error "cua so co kich thuoc 0"; exit 1 }

# Bring it to the front once more: the shell the script was started from may
# have taken the foreground in the meantime.
[void][VpnWindow]::ForceForeground($handle)
Start-Sleep -Milliseconds 400

# CopyFromScreen rather than PrintWindow: an OpenGL surface is not reachable
# through WM_PRINT, and PrintWindow returns a blank rectangle.
$bitmap = New-Object System.Drawing.Bitmap $width, $height
$graphics = [System.Drawing.Graphics]::FromImage($bitmap)
$graphics.CopyFromScreen($rect.Left, $rect.Top, 0, 0, $bitmap.Size)
$graphics.Dispose()

$full = [IO.Path]::GetFullPath($Out)
$bitmap.Save($full, [System.Drawing.Imaging.ImageFormat]::Png)
$bitmap.Dispose()

Write-Output ("[OK] {0}x{1} -> {2}" -f $width, $height, $full)
