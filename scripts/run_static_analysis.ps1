# MSVC static analysis (/analyze) for the NetSentry X core library.
#
# Warnings from third-party code (sqlite, spdlog, fmt) are recorded but do not
# fail the step. Any warning in src/ fails it.
param(
    [string]$BuildDir = "build-analyze",
    [string]$Json = "qa\static-analysis.json",
    [string]$LogDir = "qa\logs"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
function Resolve-OutPath([string]$p) {
    if ([System.IO.Path]::IsPathRooted($p)) { return $p }
    return (Join-Path $root $p)
}
$jsonPath = Resolve-OutPath $Json
$logPath = Resolve-OutPath $LogDir
New-Item -ItemType Directory -Force -Path $logPath | Out-Null
$buildPath = Resolve-OutPath $BuildDir
$log = Join-Path $logPath "static-analysis.log"
$env:MSYS2_ARG_CONV_EXCL = "*"

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\configure.ps1") `
    -BuildDir $buildPath -ExtraArgs "-DNSX_ANALYZE=ON -DNSX_BUILD_TESTS=OFF" 2>&1 |
    Tee-Object -FilePath (Join-Path $logPath "analyze-configure.log")
if ($LASTEXITCODE -ne 0) { throw "Static analysis configure failed" }

# Single-threaded: /analyze with many parallel cl.exe processes can exhaust memory.
$out = & cmake --build $buildPath --config Release --target netsentry_core --parallel 1 -- /p:CL_MPCount=1 2>&1
$code = $LASTEXITCODE
$out | Tee-Object -FilePath $log
if ($code -ne 0) { throw "Static analysis build failed" }

# Join the lines without wrapping. Out-String wraps long lines at the console
# width, which used to split the source path from the warning and made every
# third-party warning look like a project warning.
$text = [string]::Join("`n", $out)
$all = [regex]::Matches($text, "warning C\d+")
$lines = $text -split "`n"
$own = @()
for ($i = 0; $i -lt $lines.Count; ++$i) {
    $line = $lines[$i]
    if ($line -notmatch "warning C\d+") { continue }
    if ($line -notmatch "netsentry_core\.vcxproj") { continue }
    # The source path can sit on the line before the warning text.
    $context = $line
    if ($i -gt 0) { $context = $lines[$i - 1] + " " + $line }
    if ($context -match "third_party") { continue }
    $own += ($context.Trim())
}

$report = [ordered]@{
    tool = "run_static_analysis"
    status = if ($own.Count -eq 0) { "PASS" } else { "FAIL" }
    analyzer = "MSVC /analyze"
    scope = "src/ (netsentry_core)"
    note = "Third-party sources are built separately and are not part of this result."
    projectWarnings = $own.Count
    compilerWarningsSeen = $all.Count
    when = (Get-Date).ToString("o")
    projectWarningDetails = @($own)
}
[System.IO.File]::WriteAllText($jsonPath, ($report | ConvertTo-Json -Depth 4),
    (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Static analysis: $($report.status), project warnings=$($own.Count)"
if ($own.Count -gt 0) {
    $own | ForEach-Object { Write-Host $_ }
    exit 1
}
exit 0
