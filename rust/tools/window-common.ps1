# Shared helper: locate the real 292VPN window.
#
# `Process.MainWindowHandle` is not reliable here: the UI process also owns a
# console window when started from a shell, and after a minimize it can report
# the console instead. The top-level window has a stable class name, so both the
# capture and the click scripts look it up by class.
#
# Two classes matter: the Tauri build used "Tauri Window", the Slint build is
# winit's "Window Class". Both are tried so a stale script cannot silently grab
# nothing.

Add-Type @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public class VpnWindow {
    public delegate bool EnumProc(IntPtr h, IntPtr p);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr p);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, IntPtr pid);
    [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint from, uint to, bool attach);
    [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
    [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(
        IntPtr h, int attr, out RECT r, int size);

    public static IntPtr Find(uint pid, string[] classes) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((h, p) => {
            uint wpid;
            GetWindowThreadProcessId(h, out wpid);
            if (wpid != pid || !IsWindowVisible(h)) { return true; }
            var sb = new StringBuilder(256);
            GetClassName(h, sb, 256);
            string klass = sb.ToString();
            foreach (string want in classes) {
                if (klass == want) { found = h; return false; }
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    // Windows only grants the foreground to the process owning the last input.
    // Attaching to the current foreground thread is the documented workaround
    // and is what makes a passive screenshot of a topmost window reliable.
    public static void ForceForeground(IntPtr h) {
        uint self = GetCurrentThreadId();
        IntPtr fg = GetForegroundWindow();
        uint other = 0;
        if (fg != IntPtr.Zero) { other = GetWindowThreadProcessId(fg, IntPtr.Zero); }
        if (other != 0 && other != self) { AttachThreadInput(other, self, true); }
        ShowWindow(h, 9);             // SW_RESTORE
        SetWindowPos(h, (IntPtr)(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0040); // HWND_TOPMOST, NOSIZE|NOMOVE|SHOWWINDOW
        SetForegroundWindow(h);
        if (other != 0 && other != self) { AttachThreadInput(other, self, false); }
    }
}
"@

function Get-VpnWindowHandle {
    param([string]$ProcessName = "292vpn-ui")

    $proc = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $proc) { throw "khong thay tien trinh $ProcessName" }

    $classes = @("Window Class", "Tauri Window")
    $handle = [IntPtr]::Zero
    for ($i = 0; $i -lt 50; $i++) {
        $handle = [VpnWindow]::Find([uint32]$proc.Id, $classes)
        if ($handle -ne [IntPtr]::Zero) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($handle -eq [IntPtr]::Zero) { throw "cua so chua san sang" }

    # SW_RESTORE also undoes a minimize; without it every later screenshot is
    # a 160x28 sliver.
    [void][VpnWindow]::ForceForeground($handle)
    Start-Sleep -Milliseconds 500
    return $handle
}

function Get-VpnWindowRect {
    param([IntPtr]$Handle)

    # DWMWA_EXTENDED_FRAME_BOUNDS (9) excludes the drop shadow; GetWindowRect
    # includes it, which would put a black border around a rounded window.
    $rect = New-Object VpnWindow+RECT
    $size = [System.Runtime.InteropServices.Marshal]::SizeOf($rect)
    $dwm = [VpnWindow]::DwmGetWindowAttribute($Handle, 9, [ref]$rect, $size)
    if ($dwm -ne 0) { [void][VpnWindow]::GetWindowRect($Handle, [ref]$rect) }
    return $rect
}
