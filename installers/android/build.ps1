<#
.SYNOPSIS
  agettalk Android build (docs/BUILDING.md, "Android"). Same behaviour as build.sh.

.DESCRIPTION
  Release signing is never in the repo. The release build type has no signingConfig, and Gradle's
  requireReleaseSigning task stops release packaging until the owner configures one locally
  (android\key.properties, ignored by git, plus a signingConfig in app\build.gradle.kts).
    - android\key.properties present -> release APK (and -Aab: app bundle).
    - otherwise (or -DebugBuild)     -> debug APK signed with the local debug key, named
      "-debug". Never publish it.
  PUB_CACHE and GRADLE_USER_HOME come from the environment. The first build may download
  Flutter/Gradle dependencies. -Offline makes `flutter pub get` offline; flutter build cannot
  pass Gradle's --offline, so Gradle may still use the network if its cache is cold.
  This file must stay UTF-8 with BOM (Windows PowerShell 5.1).
#>
param(
    [string]$OutDir,
    [switch]$DebugBuild,
    [switch]$Aab,
    [switch]$SkipTests,
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Native([string]$Exe, [string[]]$Arguments, [string]$Fail) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Exe @Arguments } finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw "$Fail (종료 코드 $LASTEXITCODE)" }
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $OutDir) { $OutDir = Join-Path $Root 'dist' }
$toml = Get-Content -Raw -Encoding UTF8 (Join-Path $Root 'Cargo.toml')
$m = [regex]::Match($toml, '(?ms)^\[workspace\.package\][^\[]*?^version\s*=\s*"([^"]+)"')
if (-not $m.Success) { throw 'Cargo.toml의 [workspace.package]에서 version을 찾지 못했습니다.' }
$Version = $m.Groups[1].Value

if (-not (Get-Command flutter -ErrorAction SilentlyContinue)) {
    throw 'flutter를 찾을 수 없습니다. Flutter stable을 설치하고 PATH를 확인하세요 (docs/BUILDING.md).'
}
$Mobile = Join-Path $Root 'apps\mobile'
$pub = [regex]::Match((Get-Content -Raw -Encoding UTF8 (Join-Path $Mobile 'pubspec.yaml')), '(?m)^version:\s*(\S+)')
if (-not $DebugBuild -and -not (Test-Path -LiteralPath (Join-Path $Mobile 'android\key.properties'))) {
    Write-Host '[알림] android\key.properties가 없어 릴리스 서명을 할 수 없습니다. 디버그 APK(배포 금지)를 만듭니다.'
    $DebugBuild = $true
}
$pc = if ($env:PUB_CACHE) { $env:PUB_CACHE } else { '기본값' }
$gh = if ($env:GRADLE_USER_HOME) { $env:GRADLE_USER_HOME } else { '기본값' }
Write-Host "agettalk mobile (Cargo $Version, pubspec $($pub.Groups[1].Value)), PUB_CACHE=$pc, GRADLE_USER_HOME=$gh"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Push-Location $Mobile
try {
    $pubArgs = @('pub', 'get')
    if ($Offline) { $pubArgs += '--offline' }
    Invoke-Native 'flutter' $pubArgs 'flutter pub get 실패'
    if (-not $SkipTests) { Invoke-Native 'flutter' @('analyze', '--no-pub') 'flutter analyze 실패' }

    if ($DebugBuild) {
        if ($Aab) { Write-Host '[알림] 디버그 빌드에서는 app bundle(-Aab)을 만들지 않습니다.' }
        Invoke-Native 'flutter' @('build', 'apk', '--debug') 'flutter build apk --debug 실패'
        $out = Join-Path $OutDir "agettalk-mobile-$Version-android-debug.apk"
        Copy-Item -LiteralPath 'build\app\outputs\flutter-apk\app-debug.apk' -Destination $out -Force
        Write-Host "결과: $out  (디버그 키 서명, 배포 금지)"
    } else {
        Invoke-Native 'flutter' @('build', 'apk', '--release') `
            '릴리스 빌드 실패. 릴리스 서명(signingConfig)이 없으면 requireReleaseSigning이 막습니다(docs/BUILDING.md). 디버그는 -DebugBuild'
        $out = Join-Path $OutDir "agettalk-mobile-$Version-android.apk"
        Copy-Item -LiteralPath 'build\app\outputs\flutter-apk\app-release.apk' -Destination $out -Force
        Write-Host "결과: $out  (소유자 키로 서명)"
        if ($Aab) {
            Invoke-Native 'flutter' @('build', 'appbundle', '--release') 'flutter build appbundle 실패'
            $aabOut = Join-Path $OutDir "agettalk-mobile-$Version-android.aab"
            Copy-Item -LiteralPath 'build\app\outputs\bundle\release\app-release.aab' -Destination $aabOut -Force
            Write-Host "결과: $aabOut"
        }
    }
} finally { Pop-Location }

$sums = @(Get-ChildItem -LiteralPath $OutDir -File -Filter 'agettalk-*' | Sort-Object Name | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
})
Set-Content -LiteralPath (Join-Path $OutDir 'SHA256SUMS') -Value $sums -Encoding Ascii
Write-Host "SHA256SUMS: $(Join-Path $OutDir 'SHA256SUMS')"
$sums | ForEach-Object { Write-Host "  $_" }
