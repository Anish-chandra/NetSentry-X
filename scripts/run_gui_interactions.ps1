# Automated GUI interaction checks for NetSentry X.
#
# The application has a script mode (--ui-script=<file>). A script sends real
# mouse presses and character input through the same Dear ImGui input path that a
# physical mouse and keyboard use. Each step targets a widget rectangle that the
# running application reported in the previous frame, so the click lands on the
# real control. Screenshots come from the Direct3D back buffer after the action.
#
# These checks cover the interactions that the page screenshots cannot:
#   - alert severity filter, row selection, local explanation and acknowledgement
#   - packet search text and the filtered result count
#   - settings save and restart persistence
#
# Native common file dialogs cannot be driven this way. See docs/TESTING.md for
# the documented manual procedure.
param(
    [string]$Exe = "build\bin\Release\NetSentryX.exe",
    [string]$Capture = "samples\netsentry-demo.pcap",
    [string]$OutDir = "qa\screenshots",
    [string]$DataDir = "qa\gui-data",
    [string]$Json = "qa\gui-interaction-results.json"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$exePath = (Resolve-Path $Exe).Path
$capturePath = (Resolve-Path $Capture).Path
$scriptDir = Join-Path $root "qa\gui-scripts"
$outPath = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $root $OutDir }
$dataPath = if ([System.IO.Path]::IsPathRooted($DataDir)) { $DataDir } else { Join-Path $root $DataDir }
$resultDir = Join-Path $root "qa\gui"
New-Item -ItemType Directory -Force -Path $outPath, $resultDir | Out-Null

# A fresh data folder means the settings start from their defaults, so the
# restart check proves a real load from disk.
Remove-Item $dataPath -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $dataPath | Out-Null
Remove-Item (Join-Path $dataPath "config.json") -Force -ErrorAction SilentlyContinue
$env:NSX_DATA_DIR = $dataPath

Add-Type -AssemblyName System.Drawing

function Invoke-UiScript {
    param([string]$Name)
    $scriptPath = Join-Path $scriptDir "$Name.txt"
    $resultFile = Join-Path $resultDir "$Name-result.json"
    Remove-Item $resultFile -Force -ErrorAction SilentlyContinue
    $argLine = "--ui-script=`"$scriptPath`" --ui-result=`"$resultFile`" `"$capturePath`""
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $exePath -ArgumentList $argLine -PassThru
    if (-not $p.WaitForExit(90000)) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        $sw.Stop()
        return [pscustomobject]@{ name = $Name; exitCode = -1; seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1); result = $null }
    }
    $sw.Stop()
    $result = $null
    if (Test-Path $resultFile) {
        try { $result = Get-Content $resultFile -Raw | ConvertFrom-Json } catch { $result = $null }
    }
    return [pscustomobject]@{
        name = $Name; exitCode = $p.ExitCode
        seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1); result = $result
    }
}

function Test-Frame([string]$Path) {
    if (-not (Test-Path $Path)) { return @{ ok = $false; detail = "screenshot missing" } }
    if ((Get-Item $Path).Length -lt 50000) { return @{ ok = $false; detail = "screenshot is too small" } }
    $bmp = [System.Drawing.Bitmap]::FromFile($Path)
    try {
        if ($bmp.Width -lt 900 -or $bmp.Height -lt 600) {
            return @{ ok = $false; detail = "frame $($bmp.Width)x$($bmp.Height) is too small" }
        }
        $sum = 0L; $count = 0; $colours = @{}
        $stepX = [Math]::Max(1, [int]($bmp.Width / 60))
        $stepY = [Math]::Max(1, [int]($bmp.Height / 40))
        for ($y = 0; $y -lt $bmp.Height; $y += $stepY) {
            for ($x = 0; $x -lt $bmp.Width; $x += $stepX) {
                $c = $bmp.GetPixel($x, $y)
                $sum += ($c.R + $c.G + $c.B); $count += 3
                $colours["$($c.R)-$($c.G)-$($c.B)"] = 1
            }
        }
        $mean = if ($count -gt 0) { [Math]::Round($sum / $count, 1) } else { 0 }
        if ($mean -lt 5 -or $colours.Count -lt 4) {
            return @{ ok = $false; detail = "frame looks blank (mean=$mean, colours=$($colours.Count))" }
        }
        return @{ ok = $true; detail = "$($bmp.Width)x$($bmp.Height) mean=$mean colours=$($colours.Count)" }
    } finally {
        $bmp.Dispose()
    }
}

$scenarios = @()
$failed = 0

function Add-Check {
    param($List, [string]$Name, [bool]$Ok, [string]$Detail)
    $List.Add([pscustomobject]@{ check = $Name; ok = $Ok; detail = $Detail })
    if (-not $Ok) { $script:failed++ }
}

# 1. Alert center: severity filter, selection, explanation, acknowledgement.
$run = Invoke-UiScript "alerts"
$checks = New-Object System.Collections.ArrayList
Add-Check $checks "process exits with code 0" ($run.exitCode -eq 0) "exit=$($run.exitCode)"
$r = $run.result
Add-Check $checks "script reported success" ($null -ne $r -and $r.ok -eq $true) "ok=$($r.ok)"
if ($r) {
    Add-Check $checks "severity filter set to High and above" ($r.state.alerts.severityFilter -eq 3) "filter=$($r.state.alerts.severityFilter)"
    Add-Check $checks "severity filter hides lower severities" ($r.state.alerts.visible -lt $r.state.alerts.total -and $r.state.alerts.visible -gt 0) "visible=$($r.state.alerts.visible) of $($r.state.alerts.total)"
    Add-Check $checks "alert row selection" ($r.state.alerts.selectedId -gt 0) "selectedId=$($r.state.alerts.selectedId)"
    Add-Check $checks "local explanation produced" ($r.state.alerts.explanationChars -gt 50) "chars=$($r.state.alerts.explanationChars)"
    Add-Check $checks "explanation uses local rules" ($r.state.alerts.explanationSource -like "local*") "source=$($r.state.alerts.explanationSource)"
    Add-Check $checks "alert acknowledged by the button" ($r.state.alerts.acknowledged -ge 1) "acked=$($r.state.alerts.acknowledged)"
}
$before = $null; $filtered = $null
$p1 = Join-Path $resultDir "alerts-before.json"; $p2 = Join-Path $resultDir "alerts-filtered.json"
if ((Test-Path $p1) -and (Test-Path $p2)) {
    $before = Get-Content $p1 -Raw | ConvertFrom-Json
    $filtered = Get-Content $p2 -Raw | ConvertFrom-Json
    Add-Check $checks "before state has all severities" ($before.alerts.visible -eq $before.alerts.total -and $before.alerts.severityFilter -eq 0) "visible=$($before.alerts.visible) filter=$($before.alerts.severityFilter)"
    Add-Check $checks "filtered state is smaller than before" ($filtered.alerts.visible -lt $before.alerts.visible) "$($filtered.alerts.visible) < $($before.alerts.visible)"
} else {
    Add-Check $checks "state dumps written" $false "missing $p1 or $p2"
}
$frame = Test-Frame (Join-Path $outPath "interaction-alert-ack.bmp")
Add-Check $checks "acknowledgement screenshot" $frame.ok $frame.detail
$scenarios += [pscustomobject]@{ name = "alert filter, explain, acknowledge"; script = "alerts"; exitCode = $run.exitCode; seconds = $run.seconds; checks = $checks; ok = -not ($checks | Where-Object { -not $_.ok }) }

# 2. Packet inspector: search text narrows the list.
$run = Invoke-UiScript "packets"
$checks = New-Object System.Collections.ArrayList
Add-Check $checks "process exits with code 0" ($run.exitCode -eq 0) "exit=$($run.exitCode)"
$r = $run.result
Add-Check $checks "script reported success" ($null -ne $r -and $r.ok -eq $true) "ok=$($r.ok)"
if ($r) {
    Add-Check $checks "search text entered" ($r.state.packets.filterText -eq "198.51.100") "filter='$($r.state.packets.filterText)'"
    Add-Check $checks "search narrowed the packet list" ($r.state.packets.visible -gt 0 -and $r.state.packets.visible -lt $r.state.packets.total) "visible=$($r.state.packets.visible) of $($r.state.packets.total)"
}
$frame = Test-Frame (Join-Path $outPath "interaction-packet-search.bmp")
Add-Check $checks "search screenshot" $frame.ok $frame.detail
$scenarios += [pscustomobject]@{ name = "packet search"; script = "packets"; exitCode = $run.exitCode; seconds = $run.seconds; checks = $checks; ok = -not ($checks | Where-Object { -not $_.ok }) }

# 3. Settings: change a control and click Save.
$configPath = Join-Path $dataPath "config.json"
$run = Invoke-UiScript "settings-save"
$checks = New-Object System.Collections.ArrayList
Add-Check $checks "process exits with code 0" ($run.exitCode -eq 0) "exit=$($run.exitCode)"
$r = $run.result
Add-Check $checks "script reported success" ($null -ne $r -and $r.ok -eq $true) "ok=$($r.ok)"
if ($r) {
    Add-Check $checks "checkbox changed the live setting" ($r.state.config.promiscuous -eq $false) "promiscuous=$($r.state.config.promiscuous)"
    Add-Check $checks "Save wrote config.json" ($r.state.configOnDisk.promiscuous -eq $false) "onDisk=$($r.state.configOnDisk.promiscuous)"
}
Add-Check $checks "config.json exists on disk" (Test-Path $configPath) $configPath
$frame = Test-Frame (Join-Path $outPath "interaction-settings-saved.bmp")
Add-Check $checks "settings screenshot" $frame.ok $frame.detail
$scenarios += [pscustomobject]@{ name = "settings save"; script = "settings-save"; exitCode = $run.exitCode; seconds = $run.seconds; checks = $checks; ok = -not ($checks | Where-Object { -not $_.ok }) }

# 4. Restart: a new process must load the saved setting. The script does not
#    touch the checkbox, so the value can only come from config.json.
$run = Invoke-UiScript "settings-restart"
$checks = New-Object System.Collections.ArrayList
Add-Check $checks "process exits with code 0" ($run.exitCode -eq 0) "exit=$($run.exitCode)"
$r = $run.result
Add-Check $checks "script reported success" ($null -ne $r -and $r.ok -eq $true) "ok=$($r.ok)"
if ($r) {
    Add-Check $checks "setting persisted after restart" ($r.state.config.promiscuous -eq $false) "promiscuous=$($r.state.config.promiscuous)"
    Add-Check $checks "disk value also false" ($r.state.configOnDisk.promiscuous -eq $false) "onDisk=$($r.state.configOnDisk.promiscuous)"
}
$frame = Test-Frame (Join-Path $outPath "interaction-settings-restarted.bmp")
Add-Check $checks "restart screenshot" $frame.ok $frame.detail
$scenarios += [pscustomobject]@{ name = "settings restart persistence"; script = "settings-restart"; exitCode = $run.exitCode; seconds = $run.seconds; checks = $checks; ok = -not ($checks | Where-Object { -not $_.ok }) }

$summary = [ordered]@{
    tool = "run_gui_interactions"
    ok = ($failed -eq 0)
    failedChecks = $failed
    when = (Get-Date).ToString("o")
    scenarios = $scenarios
}
$jsonFull = if ([System.IO.Path]::IsPathRooted($Json)) { $Json } else { Join-Path $root $Json }
[System.IO.File]::WriteAllText($jsonFull, ($summary | ConvertTo-Json -Depth 8),
    (New-Object System.Text.UTF8Encoding($false)))

foreach ($s in $scenarios) {
    Write-Host ("{0,-34} {1}  ({2} s, exit {3})" -f $s.name, $(if ($s.ok) { "PASS" } else { "FAIL" }), $s.seconds, $s.exitCode)
    foreach ($c in $s.checks) {
        Write-Host ("    {0,-46} {1}  {2}" -f $c.check, $(if ($c.ok) { "PASS" } else { "FAIL" }), $c.detail)
    }
}
Write-Host "GUI interactions: $($scenarios.Count) scenarios, $failed failed checks."
Write-Host "Results: $Json"
if ($failed -gt 0) { exit 1 }
exit 0
