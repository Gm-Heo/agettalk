#!/usr/bin/env bash
# The AGETTALK Bridge's LaunchAgent for this account (docs/MACOS-ko.md, design S10 and D5).
# Built into AGETTALK.app/Contents/Resources by installers/macos/build.sh, next to its plist
# template. bash 3.2 (macOS) compatible.
#
#   launch-agent.sh install [--app /Applications/AGETTALK.app]
#   launch-agent.sh uninstall [--stop]
#   launch-agent.sh status
#
# install   writes ~/Library/LaunchAgents/io.initl.agettalk.bridge.plist (Bridge of the given
#           app, logs in ~/Library/Logs/AGETTALK) and loads it, which starts the Bridge now and at
#           every login. Refused if one is already installed or loaded.
# uninstall unloads it and deletes that one plist file. A running Bridge is not stopped unless
#           --stop is given (launchd then sends SIGTERM; see below).
#
# Never touched by either: the data folder, the rollback records, the Keychain item, the logs,
# the app itself. Nothing here needs or accepts root.
set -euo pipefail

label=io.initl.agettalk.bridge
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
template="$here/$label.plist.in"
agents="$HOME/Library/LaunchAgents"
plist="$agents/$label.plist"
logs="$HOME/Library/Logs/AGETTALK"

die() { printf '\n[오류] %s\n' "$2" >&2; exit "$1"; }

[[ "$(uname -s)" == Darwin ]] || die 1 "macOS 전용입니다(현재: $(uname -s))."
[[ "$(id -u)" != 0 ]] || die 1 'root(sudo)로 실행하지 마세요. Bridge를 쓸 계정으로 실행합니다.'
[[ -n "${HOME:-}" && "$HOME" == /* ]] || die 1 'HOME이 절대 경로가 아닙니다.'
uid="$(id -u)"
domain="gui/$uid"

loaded() { launchctl print "$domain/$label" >/dev/null 2>&1; }
# The pid of the running Bridge under launchd, or nothing. Never fails: under set -e and pipefail
# a failing launchctl (unloaded meanwhile), or one killed by SIGPIPE because awk stopped reading
# early, would otherwise end the script without a word. So the output is read in full first.
running_pid() {
  local out
  out="$(launchctl print "$domain/$label" 2>/dev/null)" || return 0
  awk '$1 == "pid" && $2 == "=" && !found { print $3; found = 1 }' <<<"$out"
}

# Default app: the one this script is in, else /Applications/AGETTALK.app.
default_app() {
  case "$here" in
    *.app/Contents/Resources) (cd "$here/../.." && pwd) ;;
    *) printf '/Applications/AGETTALK.app' ;;
  esac
}

cmd="${1:-}"
[[ $# -gt 0 ]] && shift
case "$cmd" in
  install)
    app="$(default_app)"
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --app) app="${2:?--app 뒤에 AGETTALK.app 경로가 필요합니다}"; shift ;;
        *) die 1 "알 수 없는 옵션: $1" ;;
      esac
      shift
    done
    [[ "$app" == /* ]] || die 1 "--app은 절대 경로여야 합니다: $app"
    bridge="$app/Contents/MacOS/agettalk-bridge"
    [[ -f "$bridge" && -x "$bridge" ]] || die 1 "Bridge 실행 파일이 없습니다: $bridge"
    # The paths go into XML (and through sed) as they are.
    case "$bridge$logs" in
      *'&'* | *'<'* | *'>'* | *'|'* | *\\*) die 1 '경로에 & < > | \ 문자가 있으면 설치하지 않습니다.' ;;
    esac
    [[ -f "$template" ]] || die 1 "plist 원본이 없습니다: $template"
    if loaded; then
      die 1 "이미 로드되어 있습니다($domain/$label). 다시 설치하려면 먼저 '$0 uninstall'을 실행하세요."
    fi
    [[ ! -e "$plist" ]] || die 1 "이미 있습니다: $plist. 다시 설치하려면 먼저 '$0 uninstall'을 실행하세요."

    mkdir -p "$agents"
    # Logs: this account only (0700 folder, 0600 files), made before launchd opens them.
    (umask 077 && mkdir -p "$logs" && touch "$logs/bridge.out.log" "$logs/bridge.err.log")
    chmod 700 "$logs"
    tmp="$(mktemp "$agents/.$label.XXXXXX")"
    trap 'rm -f "$tmp"' EXIT
    sed -e "s|@BRIDGE@|$bridge|g" -e "s|@LOGS@|$logs|g" "$template" > "$tmp"
    plutil -lint "$tmp" >/dev/null || die 1 'plist 검사(plutil -lint)에 실패했습니다.'
    chmod 644 "$tmp"
    mv "$tmp" "$plist"
    trap - EXIT
    launchctl bootstrap "$domain" "$plist" \
      || die 1 "launchctl bootstrap 실패. plist는 남아 있습니다: $plist ('$0 uninstall'로 지움)."
    echo "설치했습니다: $plist"
    echo "  Bridge: $bridge"
    echo "  로그:   $logs/bridge.out.log, bridge.err.log"
    echo "  지금 시작했고, 로그인할 때마다 시작합니다(꺼지면 다시 시작하지 않음)."
    echo "  확인: '$app/Contents/MacOS/agettalk-admin' status"
    ;;

  uninstall)
    stop=0
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --stop) stop=1 ;;
        *) die 1 "알 수 없는 옵션: $1" ;;
      esac
      shift
    done
    if loaded; then
      pid="$(running_pid)"
      if [[ -n "$pid" && $stop -eq 0 ]]; then
        die 1 "Bridge가 실행 중입니다(pid $pid). 먼저 관리 프로그램의 'Bridge 종료' 또는 'agettalk-admin shutdown'으로 끝내고 저장을 확인한 뒤 다시 실행하세요. 그래도 지금 끝내려면 --stop(launchd가 SIGTERM을 보내고, 20초 안에 저장을 마치지 못하면 Bridge는 코드 5로 끝납니다)."
      fi
      launchctl bootout "$domain/$label" || die 1 'launchctl bootout 실패. 아무것도 지우지 않았습니다.'
      echo "언로드했습니다: $domain/$label"
    fi
    if [[ -e "$plist" ]]; then
      rm -f "$plist"
      echo "지웠습니다: $plist"
    else
      echo "설치된 LaunchAgent가 없습니다: $plist"
    fi
    echo "지우지 않은 것: 데이터 폴더(~/Library/Application Support/AGETTALK), 롤백 기록(~/Library/Application Support/AGETTALK Guard), 키체인 항목(io.initl.agettalk.bridge), 로그($logs), 앱."
    ;;

  status)
    if loaded; then
      launchctl print "$domain/$label" | awk '$1 == "state" || $1 == "pid" || $0 ~ /last exit code/ || $1 == "path" { sub(/^[ \t]+/, ""); print }'
    else
      echo "로드되어 있지 않습니다($domain/$label)."
    fi
    if [[ -e "$plist" ]]; then echo "plist: $plist"; else echo "plist 없음: $plist"; fi
    ;;

  -h | --help | '')
    sed -n '2,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    [[ -n "$cmd" ]] || exit 1
    ;;

  *) die 1 "알 수 없는 명령: $cmd (install, uninstall, status)" ;;
esac
