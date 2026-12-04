# Body of installers/macos/build.sh (Linux has its own packaging since S9:
# installers/linux/build.sh -> scripts/package-linux.sh). Source it after setting AGT_OS=macos and
# AGT_UNAME=Darwin.
#
# macOS has no installer yet (docs/design/unix-bridge.md S10: .app, LaunchAgent, .dmg), and its
# Keychain path was never run on a Mac. By default this script says so and exits 2 (= not
# supported, "skip" for scripts/build-all.sh). --allow-unsupported builds a compile-check archive
# that is clearly marked as not usable.
#
# TODO(macos): .dmg + LaunchAgent in S10 (hdiutil, no new tools).

source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

allow=0 skip_tests=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --allow-unsupported) allow=1 ;;
    --skip-tests) skip_tests=1 ;;
    --offline) export CARGO_NET_OFFLINE=true ;;
    --out) AGT_OUT="${2:?--out 뒤에 폴더가 필요합니다}"; shift ;;
    -h | --help)
      echo "사용법: $0 [--allow-unsupported] [--skip-tests] [--offline] [--out 폴더]"
      exit 0 ;;
    *) agt_die 1 "알 수 없는 옵션: $1" ;;
  esac
  shift
done

[[ "$(uname -s)" == "$AGT_UNAME" ]] || agt_die 1 "이 스크립트는 $AGT_OS 전용입니다(현재: $(uname -s))."

if [[ $allow -eq 0 ]]; then
  cat >&2 <<MSG

[미지원] macOS 설치 파일은 아직 없습니다(설계 S10: .app, LaunchAgent, .dmg).
  macOS의 키체인 경로는 Mac에서 실행해 본 적이 없습니다. Linux는 installers/linux/build.sh를 쓰세요.
  컴파일 확인용 압축 파일(배포 금지)이 필요하면 --allow-unsupported 를 붙이세요.
MSG
  exit 2
fi

agt_need cargo 'Rust(rustup)를 설치하세요 (docs/BUILDING.md). 첫 빌드는 Cargo.lock의 crate를 내려받을 수 있습니다.'
version="$(agt_version)"
arch="$(agt_arch)"
name="agettalk-bridge-$version-$AGT_OS-$arch"
echo "agettalk $version ($AGT_OS/$arch), target: $AGT_TARGET, output: $AGT_OUT"

(cd "$AGT_ROOT" && cargo build --release --locked -p bridge-daemon -p bridge-admin-cli) \
  || agt_die 1 'cargo build 실패. 이 OS의 빌드는 확인된 적이 없습니다(docs/INSTALL.md).'
bin="$AGT_TARGET/release"
if [[ $skip_tests -eq 0 ]]; then
  # --help returns before anything is opened or sent. The daemon is never started.
  "$bin/agettalk-admin" --help >/dev/null || agt_die 1 'agettalk-admin --help 실패'
  echo 'smoke: agettalk-admin --help OK'
fi

stage="$(mktemp -d "${TMPDIR:-/tmp}/agettalk-pack.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$name"
cp "$bin/agettalk-bridge" "$bin/agettalk-admin" "$AGT_ROOT"/{README.md,LICENSE-MIT,LICENSE-APACHE,THIRD_PARTY.md} "$stage/$name/"
mkdir -p "$stage/$name/third_party/oracledb"
cp "$AGT_ROOT/third_party/oracledb/"{LICENSE.txt,NOTICE.txt} "$stage/$name/third_party/oracledb/"
cat > "$stage/$name/UNSUPPORTED-ko.txt" <<TXT
미지원 컴파일 확인용 빌드 - 배포 금지. 미서명 개발 빌드 (서명 없음).
macOS 설치 파일은 아직 없습니다(S10). 이 $AGT_OS 빌드는 Mac에서 확인되지 않았습니다.
docs/design/unix-bridge.md S10, docs/INSTALL.md 참고.
TXT
mkdir -p "$AGT_OUT"
tar -C "$stage" -czf "$AGT_OUT/$name.tar.gz" "$name"
echo
echo "결과: $AGT_OUT/$name.tar.gz  (미지원 컴파일 확인용, 배포 금지)"
agt_write_sums "$AGT_OUT"
