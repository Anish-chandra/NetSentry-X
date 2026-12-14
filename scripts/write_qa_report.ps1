# Builds qa/QA_REPORT.md from the JSON files that the QA pipeline produced.
# It reports only recorded results. It never invents a pass.
param(
    [string]$Version = "1.4.0",
    [string]$Zip = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$qa = Join-Path $root "qa"

function Read-JsonFile([string]$path) {
    if (-not (Test-Path $path)) { return $null }
    try { return Get-Content $path -Raw | ConvertFrom-Json } catch { return $null }
}

$steps = Read-JsonFile (Join-Path $qa "results.json")
$unit = Read-JsonFile (Join-Path $qa "unit.json")
$perf = Read-JsonFile (Join-Path $qa "performance.json")
$gui = Read-JsonFile (Join-Path $qa "gui-results.json")
$guiInteract = Read-JsonFile (Join-Path $qa "gui-interaction-results.json")
$sanitizer = Read-JsonFile (Join-Path $qa "sanitizer.json")
$static = Read-JsonFile (Join-Path $qa "static-analysis.json")
$coverage = Read-JsonFile (Join-Path $qa "coverage.json")
$verifyLog = if (Test-Path (Join-Path $qa "logs\verify.log")) {
    Get-Content (Join-Path $qa "logs\verify.log") -Raw
} else { "" }

$npcap = (Test-Path "$env:WINDIR\System32\Npcap\wpcap.dll") -or (Test-Path "$env:WINDIR\System32\wpcap.dll")
$os = [Environment]::OSVersion.VersionString
$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
$ram = [Math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("# NetSentry X QA Report")
$lines.Add("")
$lines.Add("Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  ")
$lines.Add("Version: $Version  ")
$lines.Add("Machine: Windows $os, $cpu, $ram GB RAM  ")
$lines.Add("Npcap runtime: $(if ($npcap) { 'present' } else { 'not installed - live capture not tested' })")
$lines.Add("")
$lines.Add("This report is generated from the JSON files that the automated run wrote. Every value below is a recorded result.")
$lines.Add("")

$lines.Add("## Pipeline steps")
$lines.Add("")
$lines.Add("| Step | Status | Seconds | Exit |")
$lines.Add("| --- | --- | --- | --- |")
if ($steps) {
    foreach ($s in $steps) {
        $lines.Add("| $($s.name) | $($s.status) | $($s.seconds) | $($s.exitCode) |")
    }
} else {
    $lines.Add("| - | NOT RECORDED | - | - |")
}
$lines.Add("")

$lines.Add("## Automated tests")
$lines.Add("")
if ($unit) {
    $lines.Add("- Test cases: $($unit.tests)")
    $lines.Add("- Passed: $($unit.tests - $unit.failures)")
    $lines.Add("- Failed: $($unit.failures)")
    $lines.Add("- Disabled: $($unit.disabled)")
    $lines.Add("- Duration: $([Math]::Round(($unit.time -replace '[^0-9.]', ''), 2)) s")
    $lines.Add("- Suites: $($unit.testsuites.Count)")
} else {
    $lines.Add("- Unit test JSON was not recorded in this run.")
}
$lines.Add("")

$lines.Add("## Performance")
$lines.Add("")
if ($perf) {
    $lines.Add("Capture: ``$($perf.capture)``, $($perf.packets) packets, MSVC $($perf.compiler), $($perf.processors) logical processors.")
    $lines.Add("Peak working set: $([Math]::Round($perf.peakWorkingSetBytes / 1MB, 1)) MB.")
    $lines.Add("")
    $lines.Add("| Measurement | Value | Unit | Elapsed ms |")
    $lines.Add("| --- | --- | --- | --- |")
    foreach ($r in $perf.results) {
        $lines.Add("| $($r.name) | $([Math]::Round($r.value, 1)) | $($r.unit) | $([Math]::Round($r.elapsedMs, 1)) |")
    }
} else {
    $lines.Add("No performance results were recorded in this run.")
}
$lines.Add("")

$lines.Add("## GUI pages")
$lines.Add("")
if ($gui) {
    $lines.Add("Pages checked: $($gui.pages), passed: $($gui.passed), failed: $($gui.failed), distinct frames: $($gui.uniqueFrames).")
    $lines.Add("")
    $lines.Add("| Page | Result | Size | Mean | Colours | Baseline diff | Clean exit |")
    $lines.Add("| --- | --- | --- | --- | --- | --- | --- |")
    foreach ($g in $gui.results) {
        $lines.Add("| $($g.page) | $(if ($g.ok) { 'PASS' } else { 'FAIL' }) | $($g.width)x$($g.height) | $($g.mean) | $($g.colours) | $($g.baselineDiff) | $($g.closed) |")
    }
} else {
    $lines.Add("GUI automation was not part of this run.")
}
$lines.Add("")

$lines.Add("## GUI interactions")
$lines.Add("")
if ($guiInteract) {
    $lines.Add("Real clicks and typed input through the Dear ImGui input path. Scenarios: $($guiInteract.scenarios.Count), failed checks: $($guiInteract.failedChecks).")
    $lines.Add("")
    $lines.Add("| Scenario | Result | Seconds | Check | Detail |")
    $lines.Add("| --- | --- | --- | --- | --- |")
    foreach ($s in $guiInteract.scenarios) {
        foreach ($c in $s.checks) {
            $lines.Add("| $($s.name) | $(if ($c.ok) { 'PASS' } else { 'FAIL' }) | $($s.seconds) | $($c.check) | $($c.detail) |")
        }
    }
} else {
    $lines.Add("GUI interaction checks were not part of this run.")
}
$lines.Add("")

$lines.Add("## Sanitizer and static analysis")
$lines.Add("")
if ($sanitizer) {
    $lines.Add("- AddressSanitizer: $($sanitizer.status), reports: $($sanitizer.sanitizerReports), passed tests: $($sanitizer.passedTests), failed tests: $($sanitizer.failedTests)")
} else {
    $lines.Add("- AddressSanitizer: NOT RECORDED in this run")
}
if ($static) {
    $lines.Add("- MSVC /analyze on src/: $($static.status), project warnings: $($static.projectWarnings)")
} else {
    $lines.Add("- MSVC /analyze: NOT RECORDED in this run")
}
$lines.Add("")

$lines.Add("## Code coverage")
$lines.Add("")
if ($coverage -and $coverage.status -eq "PASS") {
    $lines.Add("- Line coverage: $($coverage.linePercent)% ($($coverage.linesCovered)/$($coverage.linesValid) lines)")
    $lines.Add("- Branch coverage: $($coverage.branchPercent)%")
    foreach ($m in $coverage.modules) { $lines.Add("- $($m.module): $($m.lineRate)% of $($m.lines) lines") }
} elseif ($coverage) {
    $lines.Add("- Status: $($coverage.status). $($coverage.reason)")
} else {
    $lines.Add("- NOT RECORDED in this run.")
}
$lines.Add("")

$lines.Add("## Export verification")
$lines.Add("")
if ($verifyLog) {
    $lines.Add('```')
    $lines.Add($verifyLog.Trim())
    $lines.Add('```')
} else {
    $lines.Add("No export verification log was recorded in this run.")
}
$lines.Add("")

$lines.Add("## Release package")
$lines.Add("")
if ($Zip -and (Test-Path $Zip)) {
    $item = Get-Item $Zip
    $lines.Add("- ZIP: ``$($item.FullName)``")
    $lines.Add("- Clean-folder launch and offline analysis: see the clean_folder_test step above.")
} else {
    $lines.Add("No release package was built in this run.")
}
$lines.Add("")

$lines.Add("## Limits and unverified items")
$lines.Add("")
$lines.Add("- Live capture with Npcap is not tested on this machine. The driver is not installed.")
$lines.Add("- Native file dialogs (Open PCAP, export folder, folder links) are not clicked by automation. docs/TESTING.md records the manual procedure.")
if ($coverage -and $coverage.status -ne "PASS") {
    $lines.Add("- Code coverage is not measured on this machine: $($coverage.reason)")
}
$lines.Add("- Remote AI explanations are not tested. They need an API key and network access.")
$lines.Add("- Heuristic behaviour findings are indicators, not proof of malicious activity.")
$lines.Add("")

$out = Join-Path $qa "QA_REPORT.md"
$text = $lines -join "`r`n"
[System.IO.File]::WriteAllText($out, $text, (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText((Join-Path $root "docs\QA_REPORT.md"), $text,
    (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Wrote $out"
exit 0
