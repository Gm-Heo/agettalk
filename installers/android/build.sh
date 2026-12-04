#!/usr/bin/env bash
# agettalk Android build (docs/BUILDING.md, "Android"). Status: 미검증 by this script.
#
# Release signing is never in the repo. The release build type has no signingConfig, and Gradle's
# requireReleaseSigning task stops release packaging until the owner configures one locally
# (android/key.properties, ignored by git, plus a signingConfig in app/build.gradle.kts).
#   - android/key.properties present -> release APK (and --aab: app bundle). Fails clearly if the
#     signingConfig is still missing.
#   - otherwise (or --debug)         -> debug APK, signed with the local debug key, labelled
#     "-debug". Never publish it.
# PUB_CACHE and GRADLE_USER_HOME are taken from the environment. The first build may download
# Flutter/Gradle dependencies. --offline makes `flutter pub get` offline; flutter build has no
# way to pass Gradle's --offline, so Gradle may still use the network if its cache is cold.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../common.sh"

debug=0 aab=0 skip_tests=0 offline=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug) debug=1 ;;
    --aab) aab=1 ;;
    --skip-tests) skip_tests=1 ;;
    --offline) offline=1 ;;
    --out) AGT_OUT="${2:?--out 뒤에 폴더가 필요합니다}"; shift ;;
    -h | --help) echo "사용법: $0 [--debug] [--aab] [--skip-tests] [--offline] [--out 폴더]"; exit 0 ;;
    *) agt_die 1 "알 수 없는 옵션: $1" ;;
  esac
  shift
done

agt_need flutter 'Flutter stable을 설치하고 PATH를 확인하세요 (docs/BUILDING.md).'
version="$(agt_version)"
mobile="$AGT_ROOT/apps/mobile"
pubver="$(tr -d '\r' < "$mobile/pubspec.yaml" | awk '/^version:/ { print $2; exit }')"
if [[ $debug -eq 0 && ! -f "$mobile/android/key.properties" ]]; then
  echo '[알림] android/key.properties가 없어 릴리스 서명을 할 수 없습니다. 디버그 APK(배포 금지)를 만듭니다.'
  debug=1
fi
echo "agettalk mobile (Cargo $version, pubspec $pubver), PUB_CACHE=${PUB_CACHE:-기본값}, GRADLE_USER_HOME=${GRADLE_USER_HOME:-기본값}"

cd "$mobile"
if [[ $offline -eq 1 ]]; then flutter pub get --offline; else flutter pub get; fi
if [[ $skip_tests -eq 0 ]]; then flutter analyze --no-pub || agt_die 1 'flutter analyze 실패'; fi

mkdir -p "$AGT_OUT"
if [[ $debug -eq 1 ]]; then
  [[ $aab -eq 1 ]] && echo '[알림] 디버그 빌드에서는 app bundle(--aab)을 만들지 않습니다.'
  flutter build apk --debug || agt_die 1 'flutter build apk --debug 실패'
  out="$AGT_OUT/agettalk-mobile-$version-android-debug.apk"
  cp build/app/outputs/flutter-apk/app-debug.apk "$out"
  echo "결과: $out  (디버그 키 서명, 배포 금지)"
else
  flutter build apk --release \
    || agt_die 1 '릴리스 빌드 실패. 릴리스 서명(signingConfig)이 설정되지 않았으면 requireReleaseSigning이 막습니다(docs/BUILDING.md). 디버그는 --debug.'
  out="$AGT_OUT/agettalk-mobile-$version-android.apk"
  cp build/app/outputs/flutter-apk/app-release.apk "$out"
  echo "결과: $out  (소유자 키로 서명)"
  if [[ $aab -eq 1 ]]; then
    flutter build appbundle --release || agt_die 1 'flutter build appbundle 실패'
    cp build/app/outputs/bundle/release/app-release.aab "$AGT_OUT/agettalk-mobile-$version-android.aab"
    echo "결과: $AGT_OUT/agettalk-mobile-$version-android.aab"
  fi
fi
agt_write_sums "$AGT_OUT"
