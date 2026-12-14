# NetSentry X - one-command QA pipeline.
#
# Examples:
#   powershell -ExecutionPolicy Bypass -File scripts/run_full_qa.ps1 -All
#   powershell -ExecutionPolicy Bypass -File scripts/run_full_qa.ps1 -UnitOnly
#   powershell -ExecutionPolicy Bypass -File scripts/run_full_qa.ps1 -GUIOnly
#
# The script reports real results only. A missing driver, a skipped dialog or an
# unavailable remote service is recorded as a limitation, never as a pass.
param(
    [switch]$BuildOnly,
    [switch]$UnitOnly,
    [switch]$IntegrationOnly,
    [switch]$E2EOnly,
    [switch]$GUIOnly,
    [switch]$PerformanceOnly,
    [switch]$SecurityOnly,
    [switch]$ReleaseOnly,
    [switch]$All,
    [string]$ResultsName = "results.json"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$qaDir = Join-Path $root "qa"
$logDir = Join-Path $qaDir "logs"
$resultsPath = Join-Path $qaDir $ResultsName
New-Item -ItemType Directory -Force -Path $qaDir, $logDir | Out-Null

$version = "1.4.0"
$m = [regex]::Match((Get-Content "CMakeLists.txt" -Raw), "project\(NetSentryX VERSION ([0-9]+\.[0-9]+\.[0-9]+)")
if ($m.Success) { $version = $m.Groups[1].Value }

$exe = Join-Path $root "build\bin\Release\NetSentryX.exe"
$tests = Join-Path $root "build\Release\nsx_tests.exe"
$fixtureTool = Join-Path $root "build\bin\Release\nsx_fixtures.exe"
$verifyTool = Join-Path $root "build\bin\Release\nsx_verify.exe"
$benchTool = Join-Path $root "build\bin\Release\nsx_bench.exe"
$sample = Join-Path $root "samples\netsentry-demo.pcap"

$script:results = @()
function Invoke-Step {
    param([string]$Name, [scriptblock]$Body, [switch]$Optional)
    Write-Host ""
    Write-Host "=== $Name ==="
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $code = 0
    $message = ""
    try {
        $global:LASTEXITCODE = 0
        & $Body | Out-Host
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 0 }
    } catch {
        $code = 1
        $message = $_.Exception.Message
        Write-Host "ERROR: $message"
    }
    $sw.Stop()
    $status = if ($code -eq 0) { "PASS" } elseif ($Optional) { "BLOCKED" } else { "FAIL" }
    $script:results += [pscustomobject]@{
        name = $Name; status = $status; exitCode = $code
        seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 2); message = $message
    }
    Write-Host "$Name : $status ($($sw.Elapsed.TotalSeconds.ToString('0.0')) s)"
    return $code
}

$full = $All -or -not ($BuildOnly -or $UnitOnly -or $IntegrationOnly -or $E2EOnly -or
                        $GUIOnly -or $PerformanceOnly -or $SecurityOnly -or $ReleaseOnly)
$runBuild = $full -or $BuildOnly -or $UnitOnly -or $IntegrationOnly -or $E2EOnly -or $GUIOnly -or
            $PerformanceOnly -or $SecurityOnly
$runUnit = $full -or $UnitOnly
$runIntegration = $full -or $IntegrationOnly
$runSecurity = $full -or $SecurityOnly
$runVerify = $full -or $IntegrationOnly
$runPerf = $full -or $PerformanceOnly
$runGui = $full -or $E2EOnly -or $GUIOnly
$runRelease = $full -or $ReleaseOnly

Write-Host "NetSentry X QA pipeline, version $version"
Write-Host "Folder: $root"

# ---------------------------------------------------------------- environment
$npcap = (Test-Path "$env:WINDIR\System32\Npcap\wpcap.dll") -or (Test-Path "$env:WINDIR\System32\wpcap.dll")
if ((Invoke-Step "environment" {
            cmake --version | Out-Host
            if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) { throw "cmake is not on PATH" }
            if (-not (Test-Path "third_party\imgui\imgui.h")) { throw "third-party sources are missing" }
            Write-Host ("Npcap runtime: " + $(if ($npcap) { "present" } else { "not installed" }))
            Write-Host ("Processors: " + [Environment]::ProcessorCount)
            Write-Host ("OS: " + [Environment]::OSVersion.VersionString)
        }) -ne 0) {
    Write-Host "Environment check failed."
    exit 1
}

# ---------------------------------------------------------------------- build
if ($runBuild) {
    $buildCode = Invoke-Step "build" {
        # The generator is detected, not hard-coded: VS 2022 and VS 2026 use
        # different generator names. See scripts/configure.ps1.
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\configure.ps1") `
            -BuildDir "build" 2>&1 | Tee-Object -FilePath "$logDir\configure.log"
        if ($LASTEXITCODE -ne 0) { throw "CMake configure failed" }
        cmake --build build --config Release --target NetSentryX nsx_tests nsx_verify nsx_fixtures nsx_bench --parallel 2>&1 |
            Tee-Object -FilePath "$logDir\build.log"
        if ($LASTEXITCODE -ne 0) { throw "Build failed" }
    }
    if ($buildCode -ne 0) {
        $resultsJson = $script:results | ConvertTo-Json -Depth 4
        [System.IO.File]::WriteAllText($resultsPath, $resultsJson, (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "Build failed. Later steps cannot run."
        exit 1
    }
}

if ($BuildOnly) {
    $resultsJson = $script:results | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($resultsPath, $resultsJson, (New-Object System.Text.UTF8Encoding($false)))
    exit 0
}

# ------------------------------------------------------------------- fixtures
$fixtureCode = Invoke-Step "fixtures" {
    & $fixtureTool (Join-Path $root "tests\fixtures") 2>&1 | Tee-Object -FilePath "$logDir\fixtures.log"
    if ($LASTEXITCODE -ne 0) { throw "Fixture generation failed" }
}
if ($fixtureCode -ne 0) {
    $resultsJson = $script:results | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($resultsPath, $resultsJson, (New-Object System.Text.UTF8Encoding($false)))
    exit 1
}

# ---------------------------------------------------------------- unit tests
if ($runUnit) {
    Invoke-Step "unit_tests" {
        & $tests --gtest_output="json:$qaDir\unit.json" 2>&1 | Tee-Object -FilePath "$logDir\unit.log"
        if ($LASTEXITCODE -ne 0) { throw "Unit test suite failed" }
    } | Out-Null
}

# --------------------------------------------------------- integration tests
if ($runIntegration) {
    Invoke-Step "integration_tests" {
        & $tests "--gtest_filter=AnalysisHub.*:FixtureSuite.*:Database.*:Config.*" 2>&1 |
            Tee-Object -FilePath "$logDir\integration.log"
        if ($LASTEXITCODE -ne 0) { throw "Integration tests failed" }
    } | Out-Null
}

# ------------------------------------------------------------ security tests
if ($runSecurity) {
    Invoke-Step "security_tests" {
        & $tests "--gtest_filter=Security.*:Robustness.*:CaptureReliability.*:DatabaseReliability.*:ReportReliability.*" 2>&1 |
            Tee-Object -FilePath "$logDir\security.log"
        if ($LASTEXITCODE -ne 0) { throw "Security and robustness tests failed" }
    } | Out-Null

    Invoke-Step "static_analysis" {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\run_static_analysis.ps1") `
            -BuildDir "build-analyze" -Json (Join-Path $qaDir "static-analysis.json") -LogDir $logDir 2>&1 |
            Tee-Object -FilePath "$logDir\static-analysis-step.log"
        if ($LASTEXITCODE -ne 0) { throw "Static analysis reported warnings in project sources" }
    } | Out-Null

    Invoke-Step "coverage" {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\run_coverage.ps1") `
            -Json (Join-Path $qaDir "coverage.json") -Exe $tests 2>&1 |
            Tee-Object -FilePath "$logDir\coverage.log"
        if ($LASTEXITCODE -ne 0) { throw "Coverage tool is not available or failed" }
    } -Optional | Out-Null

    Invoke-Step "sanitizer" {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\run_sanitizer.ps1") `
            -BuildDir "build-asan" -Json (Join-Path $qaDir "sanitizer.json") -LogDir $logDir 2>&1 |
            Tee-Object -FilePath "$logDir\sanitizer.log"
        if ($LASTEXITCODE -ne 0) { throw "AddressSanitizer found a problem" }
    } | Out-Null
}

# --------------------------------------------------------------- ctest layer
if ($runUnit) {
    Invoke-Step "ctest" {
        ctest --test-dir build -C Release --output-on-failure 2>&1 | Tee-Object -FilePath "$logDir\ctest.log"
        if ($LASTEXITCODE -ne 0) { throw "CTest failed" }
    } | Out-Null
}

# ------------------------------------------------------- export verification
if ($runVerify) {
    Invoke-Step "export_verification" {
        $out = Join-Path $qaDir "verify"
        New-Item -ItemType Directory -Force -Path $out | Out-Null
        & $verifyTool $sample $out 2>&1 | Tee-Object -FilePath "$logDir\verify.log"
        if ($LASTEXITCODE -ne 0) { throw "Export verification failed" }
    } | Out-Null
}

# ---------------------------------------------------------------- performance
if ($runPerf) {
    Invoke-Step "performance" {
        & $benchTool --capture (Join-Path $root "tests\fixtures\large.pcap") --out (Join-Path $qaDir "performance.json") 2>&1 |
            Tee-Object -FilePath "$logDir\performance.log"
        if ($LASTEXITCODE -ne 0) { throw "Performance benchmark failed" }
    } | Out-Null
}

# ------------------------------------------------------------ GUI and E2E
if ($runGui) {
    Invoke-Step "gui_e2e" {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\run_gui_tests.ps1") `
            -Exe $exe -Capture $sample -OutDir (Join-Path $qaDir "screenshots") `
            -BaselineDir (Join-Path $qaDir "baseline") -Json (Join-Path $qaDir "gui-results.json") 2>&1 |
            Tee-Object -FilePath "$logDir\gui.log"
        if ($LASTEXITCODE -ne 0) { throw "GUI automation found a failing page" }
    } | Out-Null

    Invoke-Step "gui_interactions" {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\run_gui_interactions.ps1") `
            -Exe $exe -Capture $sample -OutDir (Join-Path $qaDir "screenshots") `
            -DataDir (Join-Path $qaDir "gui-data") -Json (Join-Path $qaDir "gui-interaction-results.json") 2>&1 |
            Tee-Object -FilePath "$logDir\gui-interactions.log"
        if ($LASTEXITCODE -ne 0) { throw "GUI interaction checks failed" }
    } | Out-Null
}

# ------------------------------------------------------------------- release
$script:pkg = $null
$script:zip = $null
if ($runRelease) {
    $releaseCode = Invoke-Step "release_package" {
        $pkgName = "NetSentryX-$version-win64"
        $script:pkg = Join-Path $root "dist\$pkgName"
        $script:zip = "$script:pkg.zip"
        $pkg = $script:pkg
        $zip = $script:zip
        if (Test-Path $pkg) { Remove-Item $pkg -Recurse -Force }
        if (Test-Path $zip) { Remove-Item $zip -Force }
        New-Item -ItemType Directory -Force -Path $pkg | Out-Null
        Copy-Item $exe $pkg
        Copy-Item README.md, CHANGELOG.md, THIRD_PARTY_NOTICES.md $pkg
        Copy-Item docs $pkg -Recurse
        Copy-Item samples $pkg -Recurse
        Copy-Item scripts $pkg -Recurse
        New-Item -ItemType Directory -Force -Path (Join-Path $pkg "tests\fixtures") | Out-Null
        Copy-Item "tests\fixtures\*" (Join-Path $pkg "tests\fixtures")
        $bad = Get-ChildItem $pkg -Recurse -Include *.pdb, *.db, config.json, *.log -ErrorAction SilentlyContinue
        if ($bad) { throw "Release package contains development artifacts: $($bad.FullName -join ', ')" }
        Compress-Archive -Path $pkg -DestinationPath $zip -Force
        Write-Host "Package: $pkg"
        Write-Host ("ZIP size: " + (Get-Item $zip).Length + " bytes")
    }
    if ($releaseCode -eq 0) {
        Invoke-Step "clean_folder_test" {
            $temp = Join-Path $env:TEMP ("nsx-clean-" + [guid]::NewGuid().ToString("N"))
            if (-not $script:zip -or -not (Test-Path $script:zip)) { throw "Release ZIP is missing" }
            New-Item -ItemType Directory -Force -Path $temp | Out-Null
            try {
                Expand-Archive -Path $script:zip -DestinationPath $temp -Force
                $packagedExe = Get-ChildItem $temp -Recurse -Filter NetSentryX.exe | Select-Object -First 1
                if (-not $packagedExe) { throw "Packaged executable is missing" }
                $packagedSample = Get-ChildItem $temp -Recurse -Filter netsentry-demo.pcap | Select-Object -First 1
                if (-not $packagedSample) { throw "Packaged sample capture is missing" }
                $shot = Join-Path $temp "clean-dashboard.bmp"
                $env:NSX_DATA_DIR = Join-Path $temp "data"
                $argLine = "--page=dashboard --shot=`"$shot`" `"$($packagedSample.FullName)`""
                $clean = Start-Process -FilePath $packagedExe.FullName -ArgumentList $argLine -PassThru
                if (-not $clean.WaitForExit(30000)) {
                    Stop-Process -Id $clean.Id -Force -ErrorAction SilentlyContinue
                    throw "Packaged application did not exit within 30 seconds"
                }
                Write-Host "Packaged application exit code: $($clean.ExitCode)"
                if ($clean.ExitCode -ne 0) { throw "Packaged application failed the clean-folder run" }
                if (-not (Test-Path $shot)) { throw "Packaged application produced no rendered frame" }
                if ((Get-Item $shot).Length -lt 50000) { throw "Packaged rendered frame is blank or too small" }
                Add-Type -AssemblyName System.Drawing
                $image = [System.Drawing.Bitmap]::FromFile($shot)
                try {
                    if ($image.Width -lt 900 -or $image.Height -lt 600) { throw "Packaged frame is too small" }
                } finally { $image.Dispose() }
            } finally {
                Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue
            }
        } | Out-Null
    }
}

# -------------------------------------------------------------------- report
# Write the step records first so the report can read them.
$resultsJson = $script:results | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($resultsPath, $resultsJson, (New-Object System.Text.UTF8Encoding($false)))

$reportCode = Invoke-Step "report" {
    # -Zip is optional: a step-only run has no package to report on.
    $reportArgs = @("-Version", $version)
    if ($script:zip) { $reportArgs += @("-Zip", $script:zip) }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\write_qa_report.ps1") `
        @reportArgs 2>&1 | Tee-Object -FilePath "$logDir\report.log"
    if ($LASTEXITCODE -ne 0) { throw "QA report generation failed" }
    # Add the report to the release package, then refresh the ZIP.
    if ($script:pkg -and (Test-Path $script:pkg) -and $script:zip) {
        Copy-Item (Join-Path $root "docs\QA_REPORT.md") (Join-Path $script:pkg "docs\QA_REPORT.md") -Force
        Compress-Archive -Path $script:pkg -DestinationPath $script:zip -Force
    }
}

$resultsJson = $script:results | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($resultsPath, $resultsJson, (New-Object System.Text.UTF8Encoding($false)))

$failed = @($script:results | Where-Object { $_.status -eq "FAIL" }).Count
$blocked = @($script:results | Where-Object { $_.status -eq "BLOCKED" }).Count
Write-Host ""
Write-Host "QA summary: $($script:results.Count) steps, $failed failed, $blocked blocked."
Write-Host "Results: $resultsPath"
Write-Host "Report: $qaDir\QA_REPORT.md"
if ($failed -gt 0) { exit 1 }
exit 0
