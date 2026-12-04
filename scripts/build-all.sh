#!/usr/bin/env bash
# Builds every agettalk package that can be built on this macOS/Linux machine
# (docs/BUILDING.md, "Build scripts"). On Windows use scripts/build-all.ps1 instead.
#   steps: desktop (installers/macos or installers/linux), android, ios (macOS only)
# Each step is reported as OK, SKIP or FAIL at the end. Exit code 2 from a step means "not
# supported here" and is shown as SKIP. Outputs and SHA256SUMS go to <repo>/dist (AGT_OUT).
# CARGO_TARGET_DIR / TMPDIR are taken from the environment. The first build may download
# dependencies (crates, pub packages, Gradle, CocoaPods); --offline asks cargo and pub not to.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../installers/common.sh"

only="desktop,android,ios" common=() desktop_extra=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --only) only="${2:?--only 뒤에 단계 목록이 필요합니다 (desktop,android,ios)}"; shift ;;
    --skip-tests) common+=(--skip-tests) ;;
    --offline) common+=(--offline) ;;
    --allow-unsupported) desktop_extra+=(--allow-unsupported) ;;
    -h | --help)
      echo "사용법: $0 [--only desktop,android,ios] [--skip-tests] [--offline] [--allow-unsupported]"
      exit 0 ;;
    *) agt_die 1 "알 수 없는 옵션: $1" ;;
  esac
  shift
done

case "$(uname -s)" in
  Darwin) desktop_os=macos ;;
  Linux) desktop_os=linux ;;
  *) agt_die 1 "이 스크립트는 macOS/Linux용입니다. Windows에서는 scripts\build-all.ps1(또는 .bat)을 쓰세요." ;;
esac

IFS=',' read -r -a wanted <<< "$only"
for w in "${wanted[@]}"; do
  case "$w" in desktop | android | ios) ;; *) agt_die 1 "알 수 없는 단계: $w (가능: desktop, android, ios)" ;; esac
done
want() { local w; for w in "${wanted[@]}"; do [[ "$w" == "$1" ]] && return 0; done; return 1; }

summary=()
run_step() { # run_step <name> <script> [args...]
  local name="$1" script="$2" rc=0
  shift 2
  if ! want "$name"; then summary+=("$name|SKIP|--only에 없음"); return; fi
  printf '\n=== %s ===\n' "$name"
  bash "$script" "$@" || rc=$?
  case "$rc" in
    0) summary+=("$name|OK|") ;;
    2) summary+=("$name|SKIP|이 OS에서 미지원") ;;
    *) summary+=("$name|FAIL|종료 코드 $rc") ;;
  esac
}

run_step desktop "$AGT_ROOT/installers/$desktop_os/build.sh" ${common[@]+"${common[@]}"} ${desktop_extra[@]+"${desktop_extra[@]}"}
run_step android "$AGT_ROOT/installers/android/build.sh" ${common[@]+"${common[@]}"}
run_step ios "$AGT_ROOT/installers/ios/build.sh" ${common[@]+"${common[@]}"}

printf '\n=== 요약 ===\n'
failed=0
for row in "${summary[@]}"; do
  IFS='|' read -r n s note <<< "$row"
  printf '%-8s %-5s %s\n' "$n" "$s" "$note"
  [[ "$s" == FAIL ]] && failed=1
done
printf '\n출력 폴더: %s\n' "$AGT_OUT"
if [[ -f "$AGT_OUT/SHA256SUMS" ]]; then
  printf 'SHA256SUMS: %s\n' "$AGT_OUT/SHA256SUMS"
  sed 's/^/  /' "$AGT_OUT/SHA256SUMS"
fi
exit "$failed"
