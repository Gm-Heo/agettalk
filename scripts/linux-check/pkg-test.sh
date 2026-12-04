#!/usr/bin/env bash
# Install test of the Linux packages in a fresh container (scripts/linux-check.sh pkg-test).
# Runs as root only to install the .deb and to switch accounts; every Bridge program runs as an
# ordinary account (setpriv). Checks what can be checked without systemd as PID 1:
#   .deb: install, files and modes, programs run, a start without a key file is refused (1) and
#         creates nothing, the user unit passes `systemd-analyze verify`, removal and purge keep
#         an account's data, key file and records, and remove the programs and the unit;
#   tar.gz: install.sh as an account (no root), the unit with %h passes verify, a second run
#         (update) works, --uninstall refuses while a Bridge runs, then removes exactly what it
#         installed and keeps data, key file and records; install.sh refuses root.
# Not checked here (needs systemd as PID 1 or real hardware): enable/start/stop of the unit,
# linger, boot, journal.
set -euo pipefail

[[ "$(id -u)" == 0 && -d /out ]] || { echo "run this through scripts/linux-check.sh pkg-test" >&2; exit 1; }
deb="$(ls /out/agettalk-bridge_*_amd64.deb 2>/dev/null | tail -n 1)"
tgz="$(ls /out/agettalk-bridge-*-linux-x64.tar.gz 2>/dev/null | tail -n 1)"
[[ -f "$deb" && -f "$tgz" ]] || { echo "no packages in /out (scripts/linux-check.sh package first)" >&2; exit 1; }

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }
as() { # as <account> <command...>: a login-like environment of that account
  local user="$1"; shift
  local uid home
  uid="$(id -u "$user")"; home="$(getent passwd "$user" | cut -d: -f6)"
  install -d -m 0700 -o "$user" -g "$user" "/run/user/$uid"
  setpriv --reuid="$uid" --regid="$uid" --init-groups \
    env -i HOME="$home" USER="$user" LOGNAME="$user" PATH="$home/.local/bin:/usr/bin:/bin" \
    XDG_RUNTIME_DIR="/run/user/$uid" LANG=C.UTF-8 "$@"
}
# Marker files in an account's data, state (key file, records) folders.
markers() {
  as "$1" bash -c 'umask 077; mkdir -p ~/.local/share/agettalk ~/.local/state/agettalk/rollback/x
    echo data > ~/.local/share/agettalk/MARKER; echo key > ~/.local/state/agettalk/bridge-key
    echo rec > ~/.local/state/agettalk/rollback/x/A'
}
markers_intact() {
  as "$1" bash -c '[[ "$(cat ~/.local/share/agettalk/MARKER)" == data &&
    "$(cat ~/.local/state/agettalk/bridge-key)" == key &&
    "$(cat ~/.local/state/agettalk/rollback/x/A)" == rec ]]' || fail "$2: data, key or records of $1 changed"
}

step "deb: $(basename "$deb")"
dpkg-deb --info "$deb" | sed 's/^/  /'
dpkg-deb --contents "$deb" | sed 's/^/  /'
# Modes independent of the builder's umask: the two programs 0755, other files 0644, folders 0755.
bad="$(dpkg-deb --contents "$deb" | awk '
  $1 ~ /^d/ && $1 != "drwxr-xr-x" { print; next }
  $1 ~ /^-/ && $6 ~ /\/usr\/lib\/agettalk\/agettalk-(bridge|admin)$/ { if ($1 != "-rwxr-xr-x") print; next }
  $1 ~ /^-/ && $1 != "-rw-r--r--" { print }')"
[[ -z "$bad" ]] || fail "unexpected modes in the .deb: $bad"
echo "modes in the .deb: programs 0755, files 0644, folders 0755"
markers owner
dpkg -i "$deb" >/dev/null || fail "dpkg -i"
dpkg -s agettalk-bridge | grep -q '^Status: install ok installed' || fail "not installed"
for f in /usr/lib/agettalk/agettalk-bridge /usr/lib/agettalk/agettalk-admin; do
  [[ "$(stat -c '%a %U' "$f")" == "755 root" ]] || fail "$f: $(stat -c '%a %U' "$f")"
done
[[ "$(readlink -f /usr/bin/agettalk-admin)" == /usr/lib/agettalk/agettalk-admin ]] || fail "/usr/bin link"
unit=/usr/lib/systemd/user/agettalk-bridge.service
grep -q '^ExecStart=/usr/lib/agettalk/agettalk-bridge$' "$unit" || fail "ExecStart"
for want in '^TimeoutStopSec=30$' '^LimitCORE=0$' '^Restart=no$' '^UMask=0077$' '^NoNewPrivileges=yes$' \
  '^SuccessExitStatus=0$' '^KillSignal=SIGTERM$' '^WantedBy=default.target$'; do
  grep -q "$want" "$unit" || fail "unit lacks $want"
done
[[ ! -e /etc/systemd/user/default.target.wants/agettalk-bridge.service ]] || fail "enabled for everyone"
echo "installed; nothing enabled"

step "deb: systemd-analyze verify (system and user mode)"
systemd-analyze --version | head -n 1
out="$(systemd-analyze verify "$unit" 2>&1)" || fail "verify: $out"
printf '%s\n' "${out:-  (no findings)}"
out="$(as owner systemd-analyze --user verify "$unit" 2>&1)" || fail "verify --user: $out"
printf '%s\n' "${out:-  (no findings in user mode)}"

step "deb: the programs run as an account; a start without a key file is refused"
as owner agettalk-admin --help >/dev/null || fail "agettalk-admin --help"
as other bash -c 'code=0; agettalk-bridge </dev/null >/tmp/start.log 2>&1 || code=$?
  [[ $code == 1 ]] || { cat /tmp/start.log; echo "code $code" >&2; exit 1; }
  grep -q init-key /tmp/start.log
  [[ ! -e ~/.local/share/agettalk && ! -e ~/.local/state/agettalk/bridge-key ]]' \
  || fail "a start without a key file"
echo "refused with code 1, nothing created"
code=0; agettalk-bridge init-key </dev/null >/tmp/root.log 2>&1 || code=$?
[[ $code == 1 ]] && grep -q "refused" /tmp/root.log || fail "init-key as root: code $code"
echo "init-key as root refused"

step "deb: remove and purge keep the account's data, key file and records"
dpkg -r agettalk-bridge >/dev/null || fail "dpkg -r"
[[ ! -e /usr/lib/agettalk/agettalk-bridge && ! -e "$unit" && ! -e /usr/bin/agettalk-admin ]] || fail "files left after remove"
markers_intact owner "dpkg -r"
dpkg -i "$deb" >/dev/null && dpkg -P agettalk-bridge >/dev/null || fail "dpkg -P"
markers_intact owner "dpkg -P"
[[ ! -e /usr/share/doc/agettalk-bridge ]] || fail "docs left after purge"
echo "removed and purged; the markers are intact"

step "tar.gz: $(basename "$tgz")"
work=/home/owner/pkg
install -d -o owner -g owner "$work"
as owner tar -C "$work" -xzf "$tgz"
dir="$(ls -d "$work"/agettalk-bridge-*-linux-x64)"
cat "$dir/BUILD-INFO.txt" | sed 's/^/  /'
code=0; "$dir/install.sh" >/tmp/root-install.log 2>&1 || code=$?
[[ $code == 1 ]] && grep -q "root" /tmp/root-install.log || fail "install.sh as root: code $code"
echo "install.sh refuses root"
as owner "$dir/install.sh" || fail "install.sh"
as owner bash -c 'set -e
  [[ -x ~/.local/lib/agettalk/agettalk-bridge && -x ~/.local/lib/agettalk/agettalk-admin ]]
  [[ "$(readlink ~/.local/bin/agettalk-admin)" == "$HOME/.local/lib/agettalk/agettalk-admin" ]]
  grep -q "^ExecStart=%h/.local/lib/agettalk/agettalk-bridge$" ~/.config/systemd/user/agettalk-bridge.service
  ! grep -q "^Documentation=" ~/.config/systemd/user/agettalk-bridge.service
  agettalk-admin --help >/dev/null
  [[ -f ~/.local/share/doc/agettalk/LINUX-ko.md ]]' || fail "files after install.sh"
out="$(as owner systemd-analyze --user verify /home/owner/.config/systemd/user/agettalk-bridge.service 2>&1)" \
  || fail "verify --user (tar.gz unit): $out"
printf '%s\n' "${out:-  (no findings in user mode)}"
markers_intact owner "install.sh"
as owner "$dir/install.sh" >/dev/null || fail "install.sh a second time (update)"
as owner bash -c 'm=~/.local/lib/agettalk/INSTALLED-FILES
  [[ -z "$(sort "$m" | uniq -d)" ]] && grep -qx "$HOME/.local/lib/agettalk/agettalk-bridge" "$m" &&
  grep -qx "$HOME/.local/bin/agettalk-admin" "$m"' || fail "the manifest after the update"
echo "installed twice (update) as the account"

step "tar.gz: --uninstall refuses while a Bridge runs, then removes only what it installed"
# A stand-in process named agettalk-bridge (a copy of sleep): the check looks at names and uids.
as owner bash -c 'mkdir -p /tmp/fake && cp /bin/sleep /tmp/fake/agettalk-bridge'
# It ends by itself: $! is the subshell of `as`, so killing it would leave the process running.
as owner /tmp/fake/agettalk-bridge 3 &
fake=$!
sleep 0.5
code=0; as owner "$dir/install.sh" --uninstall >/tmp/un.log 2>&1 || code=$?
[[ $code == 1 ]] && grep -q "실행 중" /tmp/un.log || { cat /tmp/un.log; fail "--uninstall while running: code $code"; }
[[ -x /home/owner/.local/lib/agettalk/agettalk-bridge ]] || fail "removed something while refusing"
wait "$fake" 2>/dev/null || true
as owner bash -c 'echo mine > ~/.local/bin/other-tool'
as owner "$dir/install.sh" --uninstall || fail "--uninstall"
as owner bash -c '[[ ! -e ~/.local/lib/agettalk && ! -e ~/.local/bin/agettalk-admin &&
  ! -e ~/.config/systemd/user/agettalk-bridge.service && ! -e ~/.local/share/doc/agettalk &&
  "$(cat ~/.local/bin/other-tool)" == mine ]]' || fail "files after --uninstall"
markers_intact owner "--uninstall"
echo "uninstalled; data, key file, records and other files intact"

step "tar.gz: a first install cut short leaves a manifest that --uninstall uses"
# The unit folder can't be written: the programs and links are placed, then install.sh stops.
as owner bash -c 'mkdir -p ~/.config/systemd/user && chmod 500 ~/.config/systemd/user'
code=0; as owner "$dir/install.sh" >/tmp/cut.log 2>&1 || code=$?
[[ $code != 0 ]] || { cat /tmp/cut.log; fail "install.sh into an unwritable unit folder: code 0"; }
as owner bash -c 'chmod 700 ~/.config/systemd/user
  [[ -x ~/.local/lib/agettalk/agettalk-bridge ]] &&
  grep -qx "$HOME/.local/lib/agettalk/agettalk-bridge" ~/.local/lib/agettalk/INSTALLED-FILES &&
  [[ -z "$(find ~/.config/systemd/user -name "*.new.*")" ]]' || fail "the state after a cut-short install"
as owner "$dir/install.sh" --uninstall >/dev/null || fail "--uninstall after a cut-short install"
as owner bash -c '[[ ! -e ~/.local/lib/agettalk && ! -e ~/.local/bin/agettalk-admin ]]' \
  || fail "files after --uninstall of a cut-short install"
markers_intact owner "a cut-short install"
echo "cut-short install: manifest written first, --uninstall removed what was placed"

printf '\nALL PACKAGE TESTS PASSED\n'
