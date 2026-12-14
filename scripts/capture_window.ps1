# QA helper: start NetSentry X with an optional capture file and start page,
# save a screenshot of its window, then close it with WM_CLOSE.
param(
    [string]$Exe = "build\bin\Release\NetSentryX.exe",
    [string]$Capture = "",
    [string]$Page = "",
    [string]$Out = "$env:TEMP\netsentry-shot.png",
    [int]$WaitSeconds = 8
)

Add-Type @"
using System;
using System.Runtime.InteropServices;
public struct NSX_RECT { public int Left, Top, Right, Bottom; }
public class NSXWin {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out NSX_RECT r);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
}
"@
# Match the application's DPI awareness so window rects are real pixels.
[NSXWin]::SetProcessDPIAware() | Out-Null

$argLine = ""
if ($Page -ne "") { $argLine += "--page=$Page " }
if ($Capture -ne "") { $argLine += '"' + (Resolve-Path $Capture).Path + '"' }

$p = Start-Process -FilePath (Resolve-Path $Exe).Path -ArgumentList $argLine -PassThru
Start-Sleep -Seconds $WaitSeconds
# Wait for the real main window. Tooltips and toasts are small helper windows.
$main = [IntPtr]::Zero
for ($i = 0; $i -lt 60; ++$i) {
    $p.Refresh()
    if ($p.HasExited) {
        Write-Output "EXITED_EARLY code=$($p.ExitCode)"
        exit 2
    }
    if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
        $probe = New-Object NSX_RECT
        [NSXWin]::GetWindowRect($p.MainWindowHandle, [ref]$probe) | Out-Null
        if (($probe.Right - $probe.Left) -gt 800 -and ($probe.Bottom - $probe.Top) -gt 600) {
            $main = $p.MainWindowHandle
            break
        }
    }
    Start-Sleep -Milliseconds 250
}
if ($main -eq [IntPtr]::Zero) {
    Write-Output "NO_WINDOW"
    Stop-Process -Id $p.Id -Force
    exit 3
}
[NSXWin]::SetForegroundWindow($main) | Out-Null
Start-Sleep -Milliseconds 400
$r = New-Object NSX_RECT
[NSXWin]::GetWindowRect($main, [ref]$r) | Out-Null
$w = $r.Right - $r.Left
$h = $r.Bottom - $r.Top
Add-Type -AssemblyName System.Drawing
$bmp = New-Object System.Drawing.Bitmap $w, $h
$g = [System.Drawing.Graphics]::FromImage($bmp)
# PrintWindow with PW_RENDERFULLCONTENT captures DirectX content even when the
# window is covered by another window.
$hdc = $g.GetHdc()
$ok = [NSXWin]::PrintWindow($main, $hdc, 2)
$g.ReleaseHdc($hdc)
if (-not $ok) {
    Write-Output "PRINTWINDOW_FAILED"
    $g.Dispose(); $bmp.Dispose()
    Stop-Process -Id $p.Id -Force
    exit 5
}
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
# Report brightness and colour count so a black frame cannot pass as a screenshot.
$sum = 0L; $count = 0; $colours = @{}
for ($y = 0; $y -lt $h; $y += 12) {
    for ($x = 0; $x -lt $w; $x += 12) {
        $c = $bmp.GetPixel($x, $y)
        $sum += ($c.R + $c.G + $c.B)
        $count += 3
        $colours["{0}-{1}-{2}" -f $c.R, $c.G, $c.B] = 1
    }
}
$mean = if ($count -gt 0) { [math]::Round($sum / $count, 1) } else { 0 }
$g.Dispose()
$bmp.Dispose()
Write-Output "SAVED $Out ($w x $h) mean=$mean colours=$($colours.Count)"
if ($mean -lt 5 -or $colours.Count -lt 4) {
    Write-Output "BLANK_FRAME"
    Stop-Process -Id $p.Id -Force
    exit 6
}
[NSXWin]::PostMessage($main, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Start-Sleep -Seconds 3
if (-not $p.HasExited) {
    Write-Output "DID_NOT_CLOSE_ON_WM_CLOSE"
    Stop-Process -Id $p.Id -Force
    exit 4
}
Write-Output "CLOSED code=$($p.ExitCode)"
exit 0
