<#
.SYNOPSIS
  Builds every agettalk package that can be built on Windows (docs/BUILDING.md, "Build scripts").

.DESCRIPTION
  Steps: windows (installers\windows\build.ps1), android (installers\android\build.ps1),
  ios (always skipped here: it needs macOS and Xcode). Each step is reported as OK, SKIP or FAIL in
  a summary table at the end. Outputs and SHA256SUMS go to <repo>\dist (or -OutDir).
  CARGO_TARGET_DIR, TMP and TEMP are taken from the environment. The first build may download
  dependencies (crates, pub packages, Gradle); -Offline asks cargo and pub not to.
  This file must stay UTF-8 with BOM (Windows PowerShell 5.1).

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-all.ps1 -Only windows -Offline
#>
param(
    # Comma-separated steps: windows, android, ios. Default: all.
    [string[]]$Only = @('windows', 'android', 'ios'),
    # Skip the quick checks (agettalk-admin --help, flutter analyze).
    [switch]$SkipTests,
    # cargo without network (CARGO_NET_OFFLINE=true) and `flutter pub get --offline`.
    [switch]$Offline,
    [string]$OutDir
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $OutDir) { $OutDir = Join-Path $Root 'dist' }
$known = @('windows', 'android', 'ios')
$steps = @($Only | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ })
foreach ($s in $steps) {
    if ($known -notcontains $s) { throw "알 수 없는 단계: $s (가능: $($known -join ', '))" }
}
if ($Offline) { $env:CARGO_NET_OFFLINE = 'true' }

$results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Step, [string]$Status, [string]$Note) {
    $results.Add([pscustomobject]@{ Step = $Step; Status = $Status; Note = $Note })
}

foreach ($step in $known) {
    if ($steps -notcontains $step) { Add-Result $step 'SKIP' '-Only에 없음'; continue }
    Write-Host ''
    Write-Host "=== $step ==="
    try {
        switch ($step) {
            'windows' {
                $p = @{ OutDir = $OutDir }
                if ($SkipTests) { $p.SkipTests = $true }
                & (Join-Path $Root 'installers\windows\build.ps1') @p
                Add-Result $step 'OK' 'Inno Setup .exe (미서명)'
            }
            'android' {
                $p = @{ OutDir = $OutDir }
                if ($SkipTests) { $p.SkipTests = $true }
                if ($Offline) { $p.Offline = $true }
                & (Join-Path $Root 'installers\android\build.ps1') @p
                Add-Result $step 'OK' 'APK (key.properties가 없으면 디버그, 배포 금지)'
            }
            'ios' {
                Write-Host 'iOS는 macOS(Xcode)에서만 빌드할 수 있습니다: installers/ios/build.sh'
                Add-Result $step 'SKIP' 'macOS 전용'
            }
        }
    } catch {
        Write-Host "[실패] ${step}: $($_.Exception.Message)" -ForegroundColor Red
        Add-Result $step 'FAIL' $_.Exception.Message
    }
}

Write-Host ''
Write-Host '=== 요약 ==='
$results | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host
Write-Host "출력 폴더: $OutDir"
$sumsFile = Join-Path $OutDir 'SHA256SUMS'
if (Test-Path -LiteralPath $sumsFile) {
    Write-Host "SHA256SUMS: $sumsFile"
    Get-Content -LiteralPath $sumsFile | ForEach-Object { Write-Host "  $_" }
}
if (@($results | Where-Object { $_.Status -eq 'FAIL' }).Count -gt 0) { exit 1 }
exit 0
