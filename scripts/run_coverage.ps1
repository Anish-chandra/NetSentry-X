# Code coverage for NetSentry X.
#
# MSVC has no command-line line-coverage tool in the Community toolset. The
# supported route on Windows is OpenCppCoverage (or a Visual Studio Enterprise
# coverage run). This script uses OpenCppCoverage when it is installed.
#
# When the tool is missing the script writes status=BLOCKED and exits 2. It
# never reports a coverage number that was not measured.
param(
    [string]$Json = "qa\coverage.json",
    [string]$Exe = "build\Release\nsx_tests.exe"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Resolve-OutPath([string]$p) {
    if ([System.IO.Path]::IsPathRooted($p)) { return $p }
    return (Join-Path $root $p)
}
$jsonPath = Resolve-OutPath $Json
$outDir = Split-Path -Parent $jsonPath
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$xmlPath = Join-Path $outDir "coverage.xml"

$tool = Get-Command OpenCppCoverage -ErrorAction SilentlyContinue
if (-not $tool) {
    $report = [ordered]@{
        tool = "run_coverage"
        status = "BLOCKED"
        reason = "OpenCppCoverage is not installed. Install it with: choco install opencppcoverage"
        when = (Get-Date).ToString("o")
    }
    [System.IO.File]::WriteAllText($jsonPath, ($report | ConvertTo-Json -Depth 4),
        (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "BLOCKED: $($report.reason)"
    exit 2
}

$exePath = (Resolve-Path $Exe).Path
Remove-Item $xmlPath -Force -ErrorAction SilentlyContinue
& OpenCppCoverage --sources "$root\src" --excluded_sources "$root\third_party" `
    --export_type "cobertura:$xmlPath" -- $exePath 2>&1 | Out-Host
$code = $LASTEXITCODE
if ($code -ne 0 -or -not (Test-Path $xmlPath)) {
    $report = [ordered]@{ tool = "run_coverage"; status = "FAIL"; exitCode = $code
                          reason = "OpenCppCoverage did not produce $xmlPath"; when = (Get-Date).ToString("o") }
    [System.IO.File]::WriteAllText($jsonPath, ($report | ConvertTo-Json -Depth 4),
        (New-Object System.Text.UTF8Encoding($false)))
    exit 1
}

[xml]$xml = Get-Content $xmlPath -Raw
$lineRate = [double]$xml.coverage.'line-rate'
$branchRate = [double]$xml.coverage.'branch-rate'
$linesValid = [int]$xml.coverage.'lines-valid'
$linesCovered = [int]$xml.coverage.'lines-covered'

# Module level result: package name carries the source folder.
$modules = @()
foreach ($pkg in $xml.coverage.packages.package) {
    $classes = @($pkg.classes.class)
    if ($classes.Count -eq 0) { continue }
    $valid = 0; $covered = 0
    foreach ($c in $classes) {
        $valid += [int]$c.'lines-valid'; $covered += [int]$c.'lines-covered'
    }
    $modules += [pscustomobject]@{
        module = $pkg.name
        lineRate = if ($valid -gt 0) { [Math]::Round(100.0 * $covered / $valid, 1) } else { 0 }
        lines = $valid
    }
}

$report = [ordered]@{
    tool = "run_coverage"
    status = "PASS"
    linePercent = [Math]::Round(100.0 * $lineRate, 1)
    branchPercent = [Math]::Round(100.0 * $branchRate, 1)
    linesValid = $linesValid
    linesCovered = $linesCovered
    modules = $modules
    xml = $xmlPath
    when = (Get-Date).ToString("o")
}
[System.IO.File]::WriteAllText($jsonPath, ($report | ConvertTo-Json -Depth 6),
    (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Coverage: line $($report.linePercent)% branch $($report.branchPercent)% ($linesCovered/$linesValid lines)"
exit 0
