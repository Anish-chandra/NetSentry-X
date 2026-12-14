# AddressSanitizer run for NetSentry X.
#
# MSVC AddressSanitizer needs the dynamic CRT, so this uses a separate build
# folder with -DNSX_ASAN=ON. The shipped binary stays on the static runtime.
# Any sanitizer report makes this script fail.
param(
    [string]$BuildDir = "build-asan",
    [string]$Json = "qa\sanitizer.json",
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
New-Item -ItemType Directory -Force -Path $logPath, (Split-Path -Parent $jsonPath) | Out-Null

$buildPath = Resolve-OutPath $BuildDir
$env:MSYS2_ARG_CONV_EXCL = "*"

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\configure.ps1") `
    -BuildDir $buildPath -ExtraArgs "-DNSX_ASAN=ON" 2>&1 |
    Tee-Object -FilePath (Join-Path $logPath "asan-configure.log")
if ($LASTEXITCODE -ne 0) { throw "ASan configure failed" }

& cmake --build $buildPath --config Debug --target nsx_tests --parallel 2>&1 |
    Tee-Object -FilePath (Join-Path $logPath "asan-build.log")
if ($LASTEXITCODE -ne 0) { throw "ASan build failed" }

# The sanitizer DLL ships with the MSVC toolset. Add it to PATH for the run.
# The Visual Studio folder is "2022" on VS 2022 and "18" on VS 2026, so search
# every version folder instead of one fixed path.
# The layout is <root>\<version>\<edition>\VC\..., e.g. 2022\Community or 18\Enterprise.
$asanDll = $null
foreach ($vsRoot in @("$env:ProgramFiles\Microsoft Visual Studio", "${env:ProgramFiles(x86)}\Microsoft Visual Studio")) {
    if (-not (Test-Path $vsRoot)) { continue }
    $hit = Get-ChildItem (Join-Path $vsRoot "*\*\VC\Tools\MSVC\*\bin\Hostx64\x64\clang_rt.asan_dynamic-x86_64.dll") `
        -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
    if ($hit) { $asanDll = $hit; break }
}
if (-not $asanDll) {
    $report = [ordered]@{
        tool = "run_sanitizer"; status = "BLOCKED"; when = (Get-Date).ToString("o")
        reason = "clang_rt.asan_dynamic-x86_64.dll was not found in the MSVC toolset"
    }
    [System.IO.File]::WriteAllText($jsonPath, ($report | ConvertTo-Json -Depth 4),
        (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "BLOCKED: $($report.reason)"
    exit 2
}
$env:PATH = $asanDll.DirectoryName + ";" + $env:PATH

$exe = Join-Path $buildPath "Debug\nsx_tests.exe"
$runLog = Join-Path $logPath "asan-run.log"
$testJson = Join-Path $root "qa\sanitizer-tests.json"
# Native programs write to stderr on purpose here. With ErrorActionPreference
# "Stop" PowerShell turns that into a terminating error, so relax it for the run.
$previousPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$out = & $exe --gtest_output="json:$testJson" 2>&1
$code = $LASTEXITCODE
$ErrorActionPreference = $previousPreference
$out | Tee-Object -FilePath $runLog
$text = ($out | Out-String)
$reports = ([regex]::Matches($text, "ERROR: AddressSanitizer")).Count
$passed = ([regex]::Matches($text, "\[       OK \]")).Count
$failedTests = ([regex]::Matches($text, "\[  FAILED  \]")).Count

$report = [ordered]@{
    tool = "run_sanitizer"
    status = if ($code -eq 0 -and $reports -eq 0) { "PASS" } else { "FAIL" }
    exitCode = $code
    sanitizerReports = $reports
    passedTests = $passed
    failedTests = $failedTests
    sanitizerDll = $asanDll.FullName
    when = (Get-Date).ToString("o")
}
[System.IO.File]::WriteAllText($jsonPath, ($report | ConvertTo-Json -Depth 4),
    (New-Object System.Text.UTF8Encoding($false)))
Write-Host "AddressSanitizer: $($report.status), reports=$reports, passed=$passed, failed=$failedTests"
if ($code -ne 0 -or $reports -gt 0) { exit 1 }
exit 0
