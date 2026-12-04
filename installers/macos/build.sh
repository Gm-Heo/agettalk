#!/usr/bin/env bash
# AGETTALK for macOS (Apple Silicon first; an Intel Mac builds the same way for its own CPU):
# AGETTALK.app (admin GUI, Bridge and admin CLI in Contents/MacOS, icon, LaunchAgent script),
# ad-hoc signed, and an unsigned .dmg. Run it on the Mac itself (docs/MACOS-ko.md). Status: not
# yet run on a Mac (design S10). bash 3.2 compatible.
#
#   installers/macos/build.sh [--jobs N] [--out DIR] [--offline] [--no-dmg] [--skip-tests]
#
# Output in $AGT_OUT/macos (default <repo>/dist/macos):
#   AGETTALK.app                               the app, to copy to /Applications
#   agettalk-bridge-<version>-macos-<arch>.dmg the app and an /Applications link, unsigned
#   SHA256SUMS
#
# Signing: ad-hoc only (`codesign --sign -`), no Apple developer account. Apple Silicon runs
# nothing without a signature, and ad-hoc is enough on the Mac that built it. A copy from
# elsewhere is quarantined by Gatekeeper (see docs/MACOS-ko.md, "Gatekeeper").
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../common.sh"

jobs=() dmg=1 skip_tests=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --jobs) jobs=(-j "${2:?--jobs 뒤에 숫자가 필요합니다}"); shift ;;
    --out) AGT_OUT="${2:?--out 뒤에 폴더가 필요합니다}"; shift ;;
    --offline) export CARGO_NET_OFFLINE=true ;;
    --no-dmg) dmg=0 ;;
    --skip-tests) skip_tests=1 ;;
    # macOS is built now; the flag only mattered while it was not (scripts/build-all.sh).
    --allow-unsupported) ;;
    -h | --help)
      sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) agt_die 1 "알 수 없는 옵션: $1" ;;
  esac
  shift
done

[[ "$(uname -s)" == Darwin ]] || agt_die 1 "이 스크립트는 macOS 전용입니다(현재: $(uname -s))."
agt_need cargo 'Rust(rustup)를 설치하세요 (docs/MACOS-ko.md 1절).'
for tool in codesign sips iconutil plutil ditto hdiutil; do
  agt_need "$tool" 'Xcode 명령줄 도구를 설치하세요: xcode-select --install'
done

version="$(agt_version)"
arch="$(agt_arch)"
out="$AGT_OUT/macos"
name="agettalk-bridge-$version-macos-$arch"
echo "agettalk $version (macos/$arch), target: $AGT_TARGET, output: $out"

# The GUI is not a default member of the workspace: name every package.
(cd "$AGT_ROOT" && cargo build --release --locked ${jobs[@]+"${jobs[@]}"} \
  -p bridge-daemon -p bridge-admin-cli -p agettalk-desktop) \
  || agt_die 1 'cargo build 실패 (docs/MACOS-ko.md 문제 해결).'
bin="$AGT_TARGET/release"
for b in agettalk-desktop agettalk-bridge agettalk-admin; do
  [[ -x "$bin/$b" ]] || agt_die 1 "빌드 결과가 없습니다: $bin/$b"
done
if [[ $skip_tests -eq 0 ]]; then
  # --help returns before anything is opened or sent. Nothing is started.
  "$bin/agettalk-admin" --help >/dev/null || agt_die 1 'agettalk-admin --help 실패'
  echo 'smoke: agettalk-admin --help OK'
fi

stage="$(mktemp -d "${TMPDIR:-/tmp}/agettalk-macos.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
app="$stage/AGETTALK.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/licenses/third_party/oracledb"
for b in agettalk-desktop agettalk-bridge agettalk-admin; do
  install -m 0755 "$bin/$b" "$app/Contents/MacOS/$b"
done

# Info.plist: CFBundleVersion takes only numbers and dots.
sed -e "s|@VERSION@|$version|g" -e "s|@BUILD@|${version%%-*}|g" \
  "$AGT_ROOT/installers/macos/Info.plist.in" > "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist" >/dev/null || agt_die 1 'Info.plist 검사(plutil -lint) 실패'
printf 'APPL????' > "$app/Contents/PkgInfo"

# Icon: the full-bleed 1024 px square from installers/windows/make-icon.ps1 (cleaned, opaque).
# macOS 26 puts it into its rounded shape itself; earlier versions show the square.
icon_src="$AGT_ROOT/apps/mobile/assets/icon/icon-full.png"
[[ -f "$icon_src" ]] || agt_die 1 "아이콘 원본이 없습니다: $icon_src"
iconset="$stage/AGETTALK.iconset"
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
  sips -s format png -z "$size" "$size" "$icon_src" --out "$iconset/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  sips -s format png -z "$double" "$double" "$icon_src" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/AGETTALK.icns" || agt_die 1 'iconutil 실패'

# The LaunchAgent script and its template travel inside the app (sealed by the signature).
install -m 0755 "$AGT_ROOT/installers/macos/launch-agent.sh" "$app/Contents/Resources/launch-agent.sh"
install -m 0644 "$AGT_ROOT/installers/macos/io.initl.agettalk.bridge.plist.in" \
  "$app/Contents/Resources/io.initl.agettalk.bridge.plist.in"
cp "$AGT_ROOT"/{README.md,LICENSE-MIT,LICENSE-APACHE,THIRD_PARTY.md} "$app/Contents/Resources/licenses/"
cp "$AGT_ROOT/third_party/oracledb/"{LICENSE.txt,NOTICE.txt} "$app/Contents/Resources/licenses/third_party/oracledb/"
cp "$AGT_ROOT/docs/MACOS-ko.md" "$app/Contents/Resources/"

# Ad-hoc signature: the helpers first, then the bundle (which signs the main executable and seals
# the resources). No hardened runtime, no entitlements, no timestamp (there is no identity).
codesign --force --sign - --timestamp=none --identifier io.initl.agettalk.bridge \
  "$app/Contents/MacOS/agettalk-bridge"
codesign --force --sign - --timestamp=none --identifier io.initl.agettalk.admin \
  "$app/Contents/MacOS/agettalk-admin"
codesign --force --sign - --timestamp=none "$app"
codesign --verify --deep --strict --verbose=2 "$app" || agt_die 1 'codesign --verify 실패'

mkdir -p "$out"
rm -rf "$out/AGETTALK.app"
ditto "$app" "$out/AGETTALK.app"
echo "앱: $out/AGETTALK.app"

if [[ $dmg -eq 1 ]]; then
  root="$stage/dmg"
  mkdir -p "$root"
  ditto "$app" "$root/AGETTALK.app"
  ln -s /Applications "$root/Applications"
  cat > "$root/README-ko.txt" <<TXT
AGETTALK $version (macOS $arch) - 미서명 개발 빌드 (서명 없음, ad-hoc 서명만)

설치: AGETTALK.app을 Applications로 끌어 놓습니다.
이 디스크 이미지를 다른 Mac에서 받았다면 Gatekeeper가 막습니다. 직접 빌드한 Mac에서 쓰는 것을 권장합니다.
자세한 순서와 확인 목록: AGETTALK.app/Contents/Resources/MACOS-ko.md (저장소의 docs/MACOS-ko.md).
TXT
  rm -f "$out/$name.dmg"
  hdiutil create -volname "AGETTALK $version" -srcfolder "$root" -fs HFS+ -format UDZO \
    -ov "$out/$name.dmg" >/dev/null || agt_die 1 'hdiutil create 실패'
  hdiutil verify "$out/$name.dmg" >/dev/null || agt_die 1 'hdiutil verify 실패'
  echo "디스크 이미지: $out/$name.dmg (미서명)"
  agt_write_sums "$out"
fi
