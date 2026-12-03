#!/usr/bin/env bash
# agettalk iOS build (docs/BUILDING.md, "iOS"). Status: 미검증 - the iOS code has never been built.
# macOS + Xcode only. Signing uses the owner's own Xcode team settings; certificates, profiles and
# keys are never stored in the repo.
#   default  -> flutter build ipa --no-codesign: an unsigned .xcarchive, packed as a tar.gz.
#   --signed -> flutter build ipa: uses the team configured in Xcode, copies the .ipa.
# The first build may download Flutter and CocoaPods dependencies.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../common.sh"

signed=0 skip_tests=0 offline=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --signed) signed=1 ;;
    --skip-tests) skip_tests=1 ;;
    --offline) offline=1 ;;
    --out) AGT_OUT="${2:?--out 뒤에 폴더가 필요합니다}"; shift ;;
    -h | --help) echo "사용법: $0 [--signed] [--skip-tests] [--offline] [--out 폴더]"; exit 0 ;;
    *) agt_die 1 "알 수 없는 옵션: $1" ;;
  esac
  shift
done

if [[ "$(uname -s)" != Darwin ]]; then
  echo '[미지원] iOS 빌드는 macOS(Xcode)에서만 할 수 있습니다.' >&2
  exit 2
fi
agt_need flutter 'Flutter stable을 설치하세요 (docs/BUILDING.md).'
agt_need xcodebuild 'Xcode를 설치하세요.'
version="$(agt_version)"
echo '[미검증] iOS 코드는 아직 한 번도 빌드하지 않았습니다(apps/mobile/ios/AGETTALK_IOS_NOTES.md).'

cd "$AGT_ROOT/apps/mobile"
if [[ $offline -eq 1 ]]; then flutter pub get --offline; else flutter pub get; fi
if [[ $skip_tests -eq 0 ]]; then flutter analyze --no-pub || agt_die 1 'flutter analyze 실패'; fi

mkdir -p "$AGT_OUT"
if [[ $signed -eq 1 ]]; then
  flutter build ipa --release || agt_die 1 'flutter build ipa 실패. Xcode에서 서명 팀을 설정했는지 확인하세요.'
  ipa="$(ls build/ios/ipa/*.ipa 2>/dev/null | head -n 1)"
  [[ -n "$ipa" ]] || agt_die 1 '.ipa 파일을 찾지 못했습니다.'
  cp "$ipa" "$AGT_OUT/agettalk-mobile-$version-ios.ipa"
  echo "결과: $AGT_OUT/agettalk-mobile-$version-ios.ipa  (미검증)"
else
  flutter build ipa --release --no-codesign || agt_die 1 'flutter build ipa --no-codesign 실패'
  out="$AGT_OUT/agettalk-mobile-$version-ios-unsigned.xcarchive.tar.gz"
  tar -C build/ios/archive -czf "$out" Runner.xcarchive
  echo "결과: $out  (서명 없음, 설치 불가, 미검증)"
fi
agt_write_sums "$AGT_OUT"
