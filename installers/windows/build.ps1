<#
.SYNOPSIS
  Builds the agettalk Windows installer (docs/BUILDING.md, "Windows installer").

.DESCRIPTION
  1. cargo build --release --locked for agettalk-bridge, agettalk-admin, agettalk-desktop
     and agettalk-vm-helper (the desktop VM helper, installed later from the GUI),
     into $env:CARGO_TARGET_DIR (or <repo>\target if it is not set), and checks that no
     test-hooks feature is in the release dependency tree.
  2. Quick smoke check: agettalk-admin --help (skip with -SkipTests). The daemon and the GUI are
     never started.
  3. Runs Inno Setup 6 (ISCC) on installers\windows\agettalk.iss.
  4. Writes SHA256SUMS over every agettalk-* file in the output folder.

  Nothing is signed (signing needs the owner's certificate, docs/RELEASING.md section 5).
  cargo and ISCC use TMP/TEMP of the calling environment for temporary files. The first cargo
  build may download the crates in Cargo.lock (pass -CargoArgs --offline to forbid that).
  This file must stay UTF-8 with BOM: Windows PowerShell 5.1 reads it as ANSI otherwise.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File installers\windows\build.ps1 -CargoArgs --offline
#>
param(
    # Output folder for the setup exe and SHA256SUMS. Default: <repo>\dist
    [string]$OutDir,
    # Path to ISCC.exe.
    [string]$Iscc = (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
    # Extra arguments for cargo build and cargo tree, for example --offline.
    [string[]]$CargoArgs = @(),
    # Package existing release exes without running cargo build (the test-hooks check still runs).
    [switch]$SkipCargoBuild,
    # Skip the quick smoke check (agettalk-admin --help).
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    # Native tools write progress to stderr; do not let PowerShell 5.1 turn that into an error.
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Exe @Arguments } finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw "$Exe 실행 실패 (종료 코드 $LASTEXITCODE)" }
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $OutDir) { $OutDir = Join-Path $Root 'dist' }

# Version from [workspace.package] in the root Cargo.toml.
$toml = Get-Content -Raw -Encoding UTF8 (Join-Path $Root 'Cargo.toml')
$m = [regex]::Match($toml, '(?ms)^\[workspace\.package\][^\[]*?^version\s*=\s*"([^"]+)"')
if (-not $m.Success) { throw 'Cargo.toml의 [workspace.package]에서 version을 찾지 못했습니다.' }
$Version = $m.Groups[1].Value
$v = [regex]::Match($Version, '^(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.]+)?$')
if (-not $v.Success) { throw "버전 형식이 x.y.z(-pre)가 아닙니다: $Version" }
$VersionN = '{0}.{1}.{2}.0' -f $v.Groups[1].Value, $v.Groups[2].Value, $v.Groups[3].Value

$TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Root 'target' }
$BinDir = Join-Path $TargetDir 'release'
$Packages = @('-p', 'bridge-daemon', '-p', 'bridge-admin-cli', '-p', 'agettalk-desktop', '-p', 'bridge-vm')

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'cargo를 찾을 수 없습니다. Rust(rustup)를 설치하고 PATH를 확인하세요 (docs/BUILDING.md).'
}
Write-Host "agettalk $Version ($VersionN), target: $TargetDir, output: $OutDir"
Push-Location $Root
try {
    if (-not $SkipCargoBuild) {
        # The helper first: its SHA-256 is built into the GUI, which refuses to install any other
        # helper file (docs/design/agent-desktop-vm.md, section 6).
        Invoke-Native 'cargo' (@('build', '--release', '--locked') + $CargoArgs + @('-p', 'bridge-vm'))
        $helperExe = Join-Path $BinDir 'agettalk-vm-helper.exe'
        $env:AGETTALK_VM_HELPER_SHA256 = (Get-FileHash -LiteralPath $helperExe -Algorithm SHA256).Hash.ToLower()
        try {
            # Without bridge-vm: a build with other packages may unify features differently and
            # relink the helper, which would change its hash.
            Invoke-Native 'cargo' (@('build', '--release', '--locked') + $CargoArgs + @('-p', 'bridge-daemon', '-p', 'bridge-admin-cli', '-p', 'agettalk-desktop'))
        } finally { Remove-Item Env:\AGETTALK_VM_HELPER_SHA256 -ErrorAction SilentlyContinue }
    }
    # A release must not contain test-hooks (docs/RELEASING.md section 3).
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $tree = & cargo tree --locked @CargoArgs @Packages -e 'normal,build,features' 2>$null
    } finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw "cargo tree 실행 실패 (종료 코드 $LASTEXITCODE)" }
    if ($tree -match 'test-hooks') { throw '출시 의존성 트리에 test-hooks가 켜져 있습니다. 배포하지 마세요.' }
} finally { Pop-Location }

foreach ($exe in 'agettalk-bridge.exe', 'agettalk-admin.exe', 'agettalk-desktop.exe', 'agettalk-vm-helper.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $BinDir $exe))) { throw "실행 파일이 없습니다: $BinDir\$exe" }
}
# The GUI must carry the hash of the helper that goes into the installer (also with -SkipCargoBuild).
$helperHash = (Get-FileHash -LiteralPath (Join-Path $BinDir 'agettalk-vm-helper.exe') -Algorithm SHA256).Hash.ToLower()
$guiText = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes((Join-Path $BinDir 'agettalk-desktop.exe')))
if ($guiText.IndexOf($helperHash, [StringComparison]::Ordinal) -lt 0) {
    throw 'agettalk-desktop.exe에 이 agettalk-vm-helper.exe의 SHA-256이 들어 있지 않습니다. -SkipCargoBuild 없이 다시 빌드하세요.'
}
Remove-Variable guiText
if (-not $SkipTests) {
    # `--help` returns before anything is opened or sent.
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & (Join-Path $BinDir 'agettalk-admin.exe') --help | Out-Null } finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw "agettalk-admin --help 실패 (종료 코드 $LASTEXITCODE)" }
    Write-Host 'smoke: agettalk-admin --help OK'
}
if (-not (Test-Path -LiteralPath $Iscc)) {
    throw "Inno Setup 6(ISCC.exe)를 찾을 수 없습니다: $Iscc  (-Iscc 로 경로를 지정하세요)"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Invoke-Native $Iscc @('/Qp', "/DAppVersion=$Version", "/DAppVersionN=$VersionN", "/DBinDir=$BinDir",
    "/O$OutDir", (Join-Path $PSScriptRoot 'agettalk.iss'))

$Setup = Join-Path $OutDir "agettalk-bridge-$Version-windows-x64-setup.exe"
if (-not (Test-Path -LiteralPath $Setup)) { throw "ISCC가 설치 파일을 만들지 않았습니다: $Setup" }

# SHA256SUMS over every release asset in the output folder (docs/RELEASING.md section 4).
$sums = @(Get-ChildItem -LiteralPath $OutDir -File -Filter 'agettalk-*' | Sort-Object Name | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
})
Set-Content -LiteralPath (Join-Path $OutDir 'SHA256SUMS') -Value $sums -Encoding Ascii

$item = Get-Item -LiteralPath $Setup
Write-Host ''
Write-Host "결과: $($item.FullName)  ($($item.Length) bytes, 미서명 개발 빌드)"
Write-Host "SHA256SUMS: $(Join-Path $OutDir 'SHA256SUMS')"
$sums | ForEach-Object { Write-Host "  $_" }
