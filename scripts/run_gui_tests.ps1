# Automated GUI and end-to-end checks for NetSentry X.
#
# The application has a QA screenshot mode (--shot=<file.bmp>). It renders one
# frame, copies the Direct3D swap-chain back buffer to a BMP file and exits with
# code 0. This does not depend on the desktop compositor, window focus or a
# screen lock, so the check works on headless and locked sessions.
#
# For every page the script:
#   1. starts the real executable with a capture, --page=<name> and --shot,
#   2. waits for the main window and checks its title,
#   3. waits for a clean exit and requires exit code 0,
#   4. validates the captured frame (size, brightness, colour count),
#   5. compares the frame with the stored baseline, when one exists.
#
# Results are written as JSON. The exit code is nonzero when a page fails.
param(
    [string]$Exe = "build\bin\Release\NetSentryX.exe",
    [string]$Capture = "samples\netsentry-demo.pcap",
    [string]$OutDir = "qa\screenshots",
    [string]$BaselineDir = "qa\baseline",
    [string]$Json = "qa\gui-results.json",
    [switch]$UpdateBaseline
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$pages = @("dashboard", "capture", "packets", "devices", "connections", "topology",
           "alerts", "behaviour", "forensics", "analytics", "settings", "logs")

$exePath = (Resolve-Path $Exe).Path
$capturePath = (Resolve-Path $Capture).Path
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $BaselineDir | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Json) | Out-Null

# Keep test data out of the user's real NetSentry X database.
$dataDir = Join-Path $root "qa\data"
Remove-Item $dataDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
$env:NSX_DATA_DIR = $dataDir

Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public struct NSX_RECT { public int Left, Top, Right, Bottom; }
public class NSX_Gui {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out NSX_RECT r);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
}
"@
[NSX_Gui]::SetProcessDPIAware() | Out-Null
Add-Type -AssemblyName System.Drawing

function Get-WindowMetrics([System.Drawing.Bitmap]$bmp) {
    $sum = 0L; $count = 0
    $colours = @{}
    $stepX = [Math]::Max(1, [int]($bmp.Width / 80))
    $stepY = [Math]::Max(1, [int]($bmp.Height / 60))
    for ($y = 0; $y -lt $bmp.Height; $y += $stepY) {
        for ($x = 0; $x -lt $bmp.Width; $x += $stepX) {
            $c = $bmp.GetPixel($x, $y)
            $sum += ($c.R + $c.G + $c.B)
            $count += 3
            $colours["$($c.R)-$($c.G)-$($c.B)"] = 1
        }
    }
    $mean = if ($count -gt 0) { [Math]::Round($sum / $count, 1) } else { 0 }
    return @{ Mean = $mean; Colours = $colours.Count }
}

function Get-PageFingerprint([System.Drawing.Bitmap]$bmp) {
    $sb = New-Object System.Text.StringBuilder
    for ($gy = 0; $gy -lt 10; ++$gy) {
        for ($gx = 0; $gx -lt 14; ++$gx) {
            $x = [int](($bmp.Width - 1) * $gx / 13)
            $y = [int](($bmp.Height - 1) * $gy / 9)
            $c = $bmp.GetPixel($x, $y)
            $grey = [int](($c.R * 0.299) + ($c.G * 0.587) + ($c.B * 0.114))
            [void]$sb.Append(($grey -shr 4).ToString("x"))
        }
    }
    return $sb.ToString()
}

function Compare-Baseline([System.Drawing.Bitmap]$bmp, [string]$baselinePath) {
    if (-not (Test-Path $baselinePath)) { return -1.0 }
    $base = [System.Drawing.Bitmap]::FromFile($baselinePath)
    try {
        if ($base.Width -ne $bmp.Width -or $base.Height -ne $bmp.Height) { return 100.0 }
        $total = 0.0
        $samples = 0
        for ($gy = 0; $gy -lt 30; ++$gy) {
            for ($gx = 0; $gx -lt 40; ++$gx) {
                $x = [int](($bmp.Width - 1) * $gx / 39)
                $y = [int](($bmp.Height - 1) * $gy / 29)
                $a = $bmp.GetPixel($x, $y)
                $b = $base.GetPixel($x, $y)
                $total += ([Math]::Abs($a.R - $b.R) + [Math]::Abs($a.G - $b.G) + [Math]::Abs($a.B - $b.B)) / 3.0
                $samples++
            }
        }
        return [Math]::Round($total / $samples, 2)
    } finally {
        $base.Dispose()
    }
}

$results = @()
$failed = 0

# Capture one page. A blank frame or a missing file is retried once: the
# Direct3D back buffer can come back empty when many windows are created in a
# row. A real failure (bad window, wrong exit code, a changed frame) is never
# retried and never hidden.
function Measure-Page([string]$page) {
    $errors = New-Object System.Collections.ArrayList
    $entry = [ordered]@{
        page = $page; ok = $false; title = ""; width = 0; height = 0
        mean = 0; colours = 0; baselineDiff = -1; baseline = "none"
        fingerprint = ""; exitCode = $null; closed = $false; seconds = 0; errors = $errors
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = $null
    $bmp = $null
    $retryable = $false
    $bmpPath = Join-Path $OutDir "nsx-$page.bmp"
    Remove-Item $bmpPath -Force -ErrorAction SilentlyContinue
    try {
        $argLine = "--page=$page --shot=`"$bmpPath`" `"$capturePath`""
        $p = Start-Process -FilePath $exePath -ArgumentList $argLine -PassThru

        # The application saves the frame after four seconds and then exits.
        $sawWindow = $false
        $titleBuf = New-Object System.Text.StringBuilder 512
        for ($i = 0; $i -lt 150; ++$i) {
            Start-Sleep -Milliseconds 100
            $p.Refresh()
            if ($p.HasExited) { break }
            if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
                $r = New-Object NSX_RECT
                [NSX_Gui]::GetWindowRect($p.MainWindowHandle, [ref]$r) | Out-Null
                if (($r.Right - $r.Left) -gt 900 -and ($r.Bottom - $r.Top) -gt 600) {
                    $sawWindow = $true
                    [void][NSX_Gui]::GetWindowText($p.MainWindowHandle, $titleBuf, 512)
                    break
                }
            }
        }
        $entry.title = $titleBuf.ToString()
        if (-not $sawWindow) { [void]$errors.Add("main window was not visible") }
        if ($entry.title -notlike "*NetSentry X*") { [void]$errors.Add("unexpected window title: $($entry.title)") }

        $exited = $p.WaitForExit(30000)
        if (-not $exited) {
            [void]$errors.Add("application did not exit within 30 seconds")
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        } else {
            $entry.closed = $true
            $entry.exitCode = $p.ExitCode
            if ($p.ExitCode -ne 0) { [void]$errors.Add("exit code $($p.ExitCode)") }
        }

        if (-not (Test-Path $bmpPath)) {
            [void]$errors.Add("application did not write the screenshot file")
            $retryable = $true
        } else {
            $bmp = [System.Drawing.Bitmap]::FromFile($bmpPath)
            $entry.width = $bmp.Width
            $entry.height = $bmp.Height
            if ($bmp.Width -lt 900 -or $bmp.Height -lt 600) {
                [void]$errors.Add("frame is too small: $($bmp.Width)x$($bmp.Height)")
            }
            $metrics = Get-WindowMetrics $bmp
            $entry.mean = $metrics.Mean
            $entry.colours = $metrics.Colours
            if ($metrics.Mean -lt 5 -or $metrics.Colours -lt 4) {
                [void]$errors.Add("frame is blank or near blank (mean=$($metrics.Mean), colours=$($metrics.Colours))")
                $retryable = $true
            }
            $entry.fingerprint = Get-PageFingerprint $bmp

            $imagePath = Join-Path $OutDir "nsx-$page.png"
            $bmp.Save($imagePath, [System.Drawing.Imaging.ImageFormat]::Png)

            $baselinePath = Join-Path $BaselineDir "nsx-$page.png"
            if ($UpdateBaseline -or -not (Test-Path $baselinePath)) {
                Copy-Item $imagePath $baselinePath -Force
                $entry.baseline = if ($UpdateBaseline) { "updated" } else { "created" }
            } else {
                $diff = Compare-Baseline $bmp $baselinePath
                $entry.baselineDiff = $diff
                $entry.baseline = "compared"
                if ($diff -gt 55) { [void]$errors.Add("frame differs from the baseline (meanDiff=$diff)") }
            }
        }
    } catch {
        [void]$errors.Add($_.Exception.Message)
    } finally {
        if ($bmp) { $bmp.Dispose() }
        Remove-Item $bmpPath -Force -ErrorAction SilentlyContinue
        $sw.Stop()
        $entry.seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
    }
    $entry.ok = ($errors.Count -eq 0)
    $entry.retryable = $retryable
    # Copy the list into the record: array += rebinding used to leave the JSON
    # with an empty errors field and no way to see why a page failed.
    $entry.errors = @($errors)
    return [pscustomobject]$entry
}

foreach ($page in $pages) {
    $attempts = 1
    $entry = Measure-Page $page
    while (-not $entry.ok -and $entry.retryable -and $attempts -lt 2) {
        $attempts++
        Write-Host ("{0,-12} retrying after: {1}" -f $page, ($entry.errors -join "; "))
        $entry = Measure-Page $page
    }
    $entry | Add-Member -NotePropertyName attempts -NotePropertyValue $attempts -Force
    if (-not $entry.ok) { $failed++ }
    $results += $entry
    Write-Host ("{0,-12} {1} {2}x{3} mean={4} colours={5} baselineDiff={6} attempts={7} {8}" -f `
        $page, $(if ($entry.ok) { "PASS" } else { "FAIL" }), $entry.width, $entry.height, `
        $entry.mean, $entry.colours, $entry.baselineDiff, $attempts, ($entry.errors -join "; "))
}

$unique = ($results | Select-Object -ExpandProperty fingerprint | Sort-Object -Unique).Count
$summary = [ordered]@{
    tool = "run_gui_tests"
    pages = $results.Count
    passed = $results.Count - $failed
    failed = $failed
    uniqueFrames = $unique
    when = (Get-Date).ToString("o")
    results = $results
}
$jsonFull = if ([System.IO.Path]::IsPathRooted($Json)) { $Json } else { Join-Path $root $Json }
[System.IO.File]::WriteAllText($jsonFull, ($summary | ConvertTo-Json -Depth 6),
    (New-Object System.Text.UTF8Encoding($false)))
Write-Host "GUI pages: $($results.Count) passed: $($results.Count - $failed) failed: $failed uniqueFrames: $unique"
Write-Host "Results: $Json"
if ($unique -lt 8) {
    Write-Host "FAIL: fewer than 8 distinct page frames. Pages may not be switching."
    exit 2
}
if ($failed -gt 0) { exit 1 }
exit 0
