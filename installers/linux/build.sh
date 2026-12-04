#!/usr/bin/env bash
# agettalk Linux packages: tar.gz and .deb for this machine's CPU (docs/LINUX-ko.md,
# docs/BUILDING.md). The work is done by scripts/package-linux.sh; this wrapper keeps the options
# of scripts/build-all.sh. Output: $AGT_OUT/linux (default <repo>/dist/linux).
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../common.sh"

args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    # The packaging script always runs its smoke test, which starts nothing.
    --skip-tests) ;;
    # Linux is supported now; the flag only mattered while it was not.
    --allow-unsupported) ;;
    --offline) export CARGO_NET_OFFLINE=true ;;
    --out) AGT_OUT="${2:?--out 뒤에 폴더가 필요합니다}"; shift ;;
    --jobs) args+=(--jobs "${2:?--jobs 뒤에 숫자가 필요합니다}"); shift ;;
    -h | --help)
      echo "사용법: $0 [--offline] [--out 폴더] [--jobs N]"
      exit 0 ;;
    *) agt_die 1 "알 수 없는 옵션: $1" ;;
  esac
  shift
done

[[ "$(uname -s)" == Linux ]] || agt_die 1 "이 스크립트는 Linux 전용입니다(현재: $(uname -s))."
exec bash "$AGT_ROOT/scripts/package-linux.sh" --out "$AGT_OUT/linux" ${args[@]+"${args[@]}"}
