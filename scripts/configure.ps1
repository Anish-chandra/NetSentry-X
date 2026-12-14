# Configure the CMake build folder with a generator that exists on this machine.
#
# GitHub-hosted runners change their Visual Studio version without warning:
# since 2026 the "windows-latest" label serves an image with Visual Studio 2026,
# so the old hard-coded "-G \"Visual Studio 17 2022\"" fails at configure time
# with "could not find any instance of Visual Studio".
#
# This script asks CMake which generators it offers, asks vswhere which Visual
# Studio instances are installed, and tries them in order. Ninja Multi-Config is
# the last resort: it also puts each configuration in its own folder
# (bin\Release, Release), so every other script keeps its paths.
#
# The chosen generator is printed and written to <BuildDir>\generator.txt.
param(
    [string]$BuildDir = "build",
    [string[]]$ExtraArgs = @(),
    # Force a generator instead of probing. Empty means probe.
    [string]$Generator = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Resolve-Path2([string]$p) {
    if ([System.IO.Path]::IsPathRooted($p)) { return $p }
    return (Join-Path $root $p)
}

$buildPath = Resolve-Path2 $BuildDir
$cache = Join-Path $buildPath "CMakeCache.txt"

# PowerShell's -File mode does not always keep an array in one argument, so an
# element may still hold several options. Split them here.
$ExtraArgs = @($ExtraArgs | ForEach-Object { $_ -split "\s+" } | Where-Object { $_ })

# A configured folder keeps its generator. Re-configuring with another one is an
# error, so reuse what is there.
if (-not $Generator -and (Test-Path $cache)) {
    $m = Select-String -Path $cache -Pattern "^CMAKE_GENERATOR:INTERNAL=(.+)$" -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($m) {
        $Generator = $m.Matches[0].Groups[1].Value.Trim()
        Write-Host "Reusing the generator from the existing build folder: $Generator"
        # No -G and no -A here: the cache already stores both, and passing a
        # platform the cache does not have is a hard error.
        $args2 = @("-S", ".", "-B", $buildPath)
        $args2 += $ExtraArgs
        & cmake @args2
        exit $LASTEXITCODE
    }
}

# Generators this CMake offers.
$offered = @()
$helpText = & cmake --help 2>$null
foreach ($line in $helpText) {
    if ($line -match "^\s*\*?\s*(Visual Studio ([0-9]{2}) ([0-9]{4}))\s*=") {
        $offered += [pscustomobject]@{ name = $Matches[1]; major = [int]$Matches[2] }
    }
}
$offered = @($offered | Sort-Object major -Descending)

# Installed Visual Studio instances, newest first.
$instances = @()
$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) {
    $raw = & $vswhere -all -prerelease -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
        -property installationVersion 2>$null
    foreach ($v in $raw) {
        if ($v -match "^([0-9]+)\.") { $instances += [int]$Matches[1] }
    }
}

$candidates = @()
if ($Generator) {
    $candidates += [pscustomobject]@{ name = $Generator; arch = ($Generator -like "Visual Studio*") }
} else {
    # Prefer the generator that matches an installed Visual Studio.
    foreach ($i in $instances) {
        $hit = $offered | Where-Object { $_.major -eq $i } | Select-Object -First 1
        if ($hit -and -not ($candidates | Where-Object { $_.name -eq $hit.name })) {
            $candidates += [pscustomobject]@{ name = $hit.name; arch = $true }
        }
    }
    foreach ($o in $offered) {
        if (-not ($candidates | Where-Object { $_.name -eq $o.name })) {
            $candidates += [pscustomobject]@{ name = $o.name; arch = $true }
        }
    }
    # Needs cl.exe on PATH, which the MSVC setup step provides.
    if ($helpText -match "Ninja Multi-Config") {
        $candidates += [pscustomobject]@{ name = "Ninja Multi-Config"; arch = $false }
    }
}

if ($candidates.Count -eq 0) {
    Write-Host "No usable CMake generator was found. Install Visual Studio with the C++ workload."
    exit 1
}

New-Item -ItemType Directory -Force -Path $buildPath | Out-Null
$probe = Join-Path $buildPath "generator-probe"

foreach ($c in $candidates) {
    Write-Host "Trying generator: $($c.name)"
    $probeArgs = @("-S", ".", "-B", $probe, "-G", $c.name)
    if ($c.arch) { $probeArgs += @("-A", "x64") }
    $probeArgs += @("-DNSX_BUILD_TESTS=OFF")
    $probeArgs += $ExtraArgs
    & cmake @probeArgs 2>&1 | Out-Host
    if ($LASTEXITCODE -eq 0) {
        Remove-Item $probe -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "Using generator: $($c.name)"
        $realArgs = @("-S", ".", "-B", $buildPath, "-G", $c.name)
        if ($c.arch) { $realArgs += @("-A", "x64") }
        $realArgs += $ExtraArgs
        & cmake @realArgs 2>&1 | Out-Host
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Set-Content -Path (Join-Path $buildPath "generator.txt") -Value $c.name -Encoding ascii
        exit 0
    }
    Remove-Item $probe -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "All generators failed. Installed Visual Studio majors: $($instances -join ', ')"
Write-Host "Generators offered by CMake: $($offered.name -join ', ')"
exit 1
