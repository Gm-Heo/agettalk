#!/usr/bin/env bash
# AGETTALK Bridge: per-account install from the tar.gz (docs/LINUX-ko.md). No root, no sudo.
#
#   ./install.sh               install or update the programs and the systemd user unit
#   ./install.sh --uninstall   remove exactly what this script installed
#
# Installs (all below this account's home; nothing else is touched):
#   ~/.local/lib/agettalk/{agettalk-bridge,agettalk-admin}   the programs
#   ~/.local/bin/{agettalk-bridge,agettalk-admin}            links to them (only if the name is free)
#   ~/.config/systemd/user/agettalk-bridge.service           the user unit (not enabled here)
#   ~/.local/share/doc/agettalk/                             guide and licenses
#
# NEVER touches the Bridge's data, key or records, neither on install nor on uninstall:
#   ~/.local/share/agettalk  ($XDG_DATA_HOME)    data directory
#   ~/.local/state/agettalk  ($XDG_STATE_HOME)   key file (bridge-key) and rollback records
# Never starts, stops, enables or restarts the Bridge, never changes a firewall, and never uses
# sudo. An update replaces the program files by rename: a running Bridge keeps running the old
# program until it is restarted.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lib="$HOME/.local/lib/agettalk"
bindir="$HOME/.local/bin"
unitdir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
unit="$unitdir/agettalk-bridge.service"
docdir="$HOME/.local/share/doc/agettalk"
manifest="$lib/INSTALLED-FILES"
programs=(agettalk-bridge agettalk-admin)

die() { printf '\n[오류] %s\n' "$1" >&2; exit 1; }
say() { printf '%s\n' "$1"; }

[[ "$(uname -s)" == Linux ]] || die "Linux 전용입니다."
[[ "$(id -u)" != 0 ]] || die "root로 실행하지 마세요. Bridge를 실행할 계정으로 sudo 없이 실행합니다."
[[ "${HOME:-}" == /* && -d "$HOME" ]] || die "HOME이 올바르지 않습니다: '${HOME:-}'"

uninstall=0
case "${1:-}" in
  "") ;;
  --uninstall) uninstall=1 ;;
  -h | --help) sed -n '2,19p' "${BASH_SOURCE[0]}"; exit 0 ;;
  *) die "알 수 없는 옵션: $1 (--uninstall 또는 없음)" ;;
esac

# A Bridge of this account that runs now (as a service or in a terminal). From /proc directly
# (pgrep may be missing): the name in `comm`, the real uid from `status` (the Bridge makes itself
# non-dumpable, so its /proc folder belongs to root).
running() {
  local me d name uid
  me="$(id -u)"
  for d in /proc/[0-9]*; do
    read -r name 2>/dev/null < "$d/comm" || continue
    [[ "$name" == agettalk-bridge ]] || continue
    uid="$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\).*/\1/p' "$d/status" 2>/dev/null)"
    [[ "$uid" == "$me" ]] && return 0
  done
  return 1
}

if [[ $uninstall == 1 ]]; then
  [[ -f "$manifest" ]] || die "$manifest 이 없습니다. 이 스크립트로 설치한 것이 없거나 이미 제거했습니다."
  if running; then
    die "Bridge가 실행 중입니다. 먼저 끝내세요: systemctl --user stop agettalk-bridge (또는 실행한 터미널에서 Ctrl+C). 아무것도 지우지 않았습니다."
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl --user is-enabled agettalk-bridge >/dev/null 2>&1; then
    systemctl --user disable agettalk-bridge >/dev/null 2>&1 || true
    say "자동 시작을 껐습니다(systemctl --user disable agettalk-bridge)."
  fi
  # Only what the manifest lists, and links only if they still point into $lib.
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    if [[ -L "$path" ]]; then
      [[ "$(readlink "$path")" == "$lib/"* ]] && rm -f "$path" && say "지움: $path"
    elif [[ -f "$path" ]]; then
      rm -f "$path" && say "지움: $path"
    fi
  done < "$manifest"
  rm -f "$manifest"
  rmdir "$lib" "$docdir/third_party/oracledb" "$docdir/third_party" "$docdir" 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1; then systemctl --user daemon-reload >/dev/null 2>&1 || true; fi
  say ""
  say "제거했습니다. 다음은 지우지 않았습니다(데이터, 키, 롤백 기록):"
  say "  ${XDG_DATA_HOME:-$HOME/.local/share}/agettalk"
  say "  ${XDG_STATE_HOME:-$HOME/.local/state}/agettalk"
  say "정말 지우려면 docs/LINUX-ko.md의 '완전히 지우기'를 읽고 직접 지우세요. 키 파일을 지우면 데이터를 다시 열 수 없습니다."
  exit 0
fi

for p in "${programs[@]}"; do
  [[ -x "$here/bin/$p" ]] || die "$here/bin/$p 이 없습니다. 압축을 푼 폴더 안에서 실행하세요."
done
[[ -f "$here/agettalk-bridge.service" ]] || die "$here/agettalk-bridge.service 가 없습니다."
want_arch="$(cat "$here/ARCH" 2>/dev/null || echo x86_64)"
[[ "$(uname -m)" == "$want_arch" ]] || die "이 패키지는 $want_arch 용입니다(이 PC: $(uname -m))."
# The programs must run here (C library version) before anything is replaced.
"$here/bin/agettalk-admin" --help >/dev/null 2>&1 \
  || die "agettalk-admin을 실행할 수 없습니다(이 Linux의 glibc가 너무 오래되었을 수 있음: BUILD-INFO.txt). 아무것도 설치하지 않았습니다. 이 PC에서 직접 빌드하세요(docs/LINUX-ko.md)."

umask 022
mkdir -p "$lib" "$bindir" "$unitdir" "$docdir/third_party/oracledb"

# The manifest grows **before** each file is placed: an install cut short (Ctrl-C, a full disk)
# still leaves a list that --uninstall can use. It keeps what an earlier install listed (removing
# only checks that a link still points into $lib).
remember() { # remember <path>
  grep -qxF -- "$1" "$manifest" 2>/dev/null || printf '%s\n' "$1" >> "$manifest"
}

# Copy to <name>.new.<pid>, then rename over the old one: never a half-written program, and a
# running Bridge keeps its old file. A copy cut short is removed on the way out.
tmp=""
trap '[[ -z "$tmp" ]] || rm -f "$tmp"' EXIT
place() { # place <source> <destination> <mode>
  remember "$2"
  tmp="$2.new.$$"
  install -m "$3" "$1" "$tmp"
  mv -f "$tmp" "$2"
  tmp=""
}

for p in "${programs[@]}"; do
  place "$here/bin/$p" "$lib/$p" 0755
done
for p in "${programs[@]}"; do
  link="$bindir/$p"
  if [[ -L "$link" && "$(readlink "$link")" == "$lib/$p" ]]; then
    remember "$link"
  elif [[ -e "$link" || -L "$link" ]]; then
    say "참고: $link 이 이미 있어 바꾸지 않았습니다. $lib/$p 을 직접 실행하세요."
  else
    remember "$link"
    ln -s "$lib/$p" "$link"
  fi
done
if [[ -f "$unit" ]] && ! cmp -s "$here/agettalk-bridge.service" "$unit"; then
  keep="$unit.old-$(date +%Y%m%d%H%M%S)"
  cp -p "$unit" "$keep"
  say "참고: 바뀐 기존 유닛 파일을 $keep 으로 보관했습니다."
fi
place "$here/agettalk-bridge.service" "$unit" 0644
for f in LINUX-ko.md README.md LICENSE-MIT LICENSE-APACHE THIRD_PARTY.md BUILD-INFO.txt; do
  [[ -f "$here/$f" ]] && place "$here/$f" "$docdir/$f" 0644
done
for f in LICENSE.txt NOTICE.txt; do
  [[ -f "$here/third_party/oracledb/$f" ]] && place "$here/third_party/oracledb/$f" "$docdir/third_party/oracledb/$f" 0644
done

reloaded=0
if command -v systemctl >/dev/null 2>&1 && systemctl --user daemon-reload >/dev/null 2>&1; then
  reloaded=1
fi

say "설치했습니다: $lib"
case ":$PATH:" in
  *":$bindir:"*) ;;
  *) say "참고: $bindir 이 PATH에 없습니다. 다시 로그인하거나 'export PATH=\"\$HOME/.local/bin:\$PATH\"'를 실행하세요." ;;
esac
[[ $reloaded == 1 ]] || say "참고: systemd 사용자 관리자에 연결하지 못했습니다. SSH로 다시 로그인한 뒤 'systemctl --user daemon-reload'를 실행하세요."
if running; then
  say "실행 중인 Bridge는 예전 프로그램 그대로입니다. 새 프로그램은 다음 시작부터 쓰입니다(docs/LINUX-ko.md '업데이트')."
fi
say ""
say "다음 단계(docs/LINUX-ko.md):"
say "  1. agettalk-bridge init-key                       (처음 한 번)"
say "  2. systemctl --user enable --now agettalk-bridge"
say "  3. agettalk-admin unlock-keys                     (시작할 때마다)"
say "  4. sudo loginctl enable-linger $(id -un)              (부팅 때 로그인 없이 시작하려면, 한 번)"
