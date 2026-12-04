#!/usr/bin/env bash
# End-to-end check of the Linux locked start (docs/design/unix-bridge.md S7, D1), inside the
# container of scripts/linux-check.sh (`scripts/linux-check.sh e2e`). Never on the Windows host.
#
# Builds the debug agettalk-bridge and agettalk-admin, then with test-only folders below
# $AGETTALK_TEST_ROOT (data, state = rollback records and key file; deleted at the end):
#   1. a start without a key file is refused with code 1, and makes no key;
#   2. init-key (passphrase typed on a pseudo terminal from `script`);
#   3. a start without a terminal waits on the unlock socket; a wrong passphrase from unlock-keys
#      is refused (1) and the Bridge keeps waiting; the right one unlocks it (0);
#   4. an admin round trip (`agettalk-admin status`, 0);
#   5. SIGTERM: a clean stop with code 0, the unlock socket gone;
#   6. a restart, unlocked again, status again, SIGTERM again;
#   7. SIGTERM while it waits for the passphrase: code 1, nothing opened, the socket gone.
# S7 review fixes: a second start while one waits is refused (1) and the first stays reachable;
# change-passphrase while it waits (the old passphrase is refused, the new one unlocks);
# unlock-keys with an unusable runtime folder is 5, not "nobody waits"; SIGTERM at recover's
# passphrase ends it at once with 1 and echo back on; Ctrl-C at unlock-keys' question ends it
# with 1 and echo back on.
# `status` while it waits says so (code 4). Step 4 also runs the owner's operations of S8 with
# the CLI: network show/set (same-network access on with the typed words, then off), the
# emergency lock with a refused loosening and an unlock by number, pairing start/show/cancel,
# devices, and a permission change of an unknown device. The container publishes no ports; the
# saved address is the container's own private one and is never listened on (no restart).
# Prints each step; exits non-zero at the first failure.
set -euo pipefail

cargo build --locked -q -p bridge-daemon -p bridge-admin-cli --bins
bin=/target/debug
bridge="$bin/agettalk-bridge"
admin="$bin/agettalk-admin"

root="$AGETTALK_TEST_ROOT/e2e-unlock-$$"
mkdir -m 0700 "$root"
export XDG_DATA_HOME="$root/share" XDG_STATE_HOME="$root/state"
log="$root/bridge.log"
pid=
cleanup() {
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid" 2>/dev/null || true; fi
  rm -rf "$root"
}
trap cleanup EXIT

pass='e2e correct horse battery'
wrong='e2e wrong passphrase!!'
step() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAILED: %s\n' "$*" >&2; [[ -f "$log" ]] && sed 's/^/  log: /' "$log" >&2; exit 1; }

# Runs a command on a pseudo terminal (`script`) and types each answer once its prompt
# ($PROMPT_RE, a basic regex; by default the passphrase's) has appeared, so that the prompt's
# TCSAFLUSH can't drop it. Prints the output; returns the command's code.
on_tty() {
  local cmd="$1"; shift
  local out="$root/tty.out" in="$root/tty.in"
  rm -f "$out" "$in"; mkfifo "$in"
  script -qefc "$cmd" /dev/null <"$in" >"$out" 2>&1 &
  local spid=$!
  exec 7>"$in"
  local seen=0 answer
  for answer in "$@"; do
    seen=$((seen + 1))
    local waited=0
    # Each prompt is counted once it is on the terminal (no line end follows it until answered).
    until [[ "$(tr -d '\r' <"$out" | grep -o "${PROMPT_RE:-assphrase: \|비밀번호: }" | wc -l)" -ge "$seen" ]]; do
      sleep 0.2; waited=$((waited + 1))
      [[ $waited -lt 300 ]] || { exec 7>&-; kill "$spid" 2>/dev/null; cat "$out"; return 99; }
    done
    sleep 0.3
    printf '%s\n' "$answer" >&7
  done
  local code=0
  wait "$spid" || code=$?
  exec 7>&-
  tr -d '\r' <"$out"
  return $code
}

# Waits until the Bridge's log shows `$1`, or it ended.
wait_log() {
  local i
  for i in $(seq 1 300); do
    grep -q -- "$1" "$log" 2>/dev/null && return 0
    kill -0 "$pid" 2>/dev/null || fail "the Bridge ended while waiting for '$1'"
    sleep 0.2
  done
  fail "no '$1' in the log within 60 s"
}

start_bridge() {
  : >"$log"
  "$bridge" </dev/null >>"$log" 2>&1 &
  pid=$!
}

stop_bridge() {
  local want="$1" code=0
  kill -TERM "$pid"
  wait "$pid" || code=$?
  pid=
  [[ $code == "$want" ]] || fail "SIGTERM: code $code, expected $want"
  echo "stopped by SIGTERM with code $code"
}

# The unlock socket only. The admin socket stays after an end through _exit (no destructors run);
# the next start removes it once nothing listens on it (S6), which step 6 needs.
sockets() { find "$XDG_RUNTIME_DIR/agettalk" -name 'unlock-*.sock' 2>/dev/null | wc -l; }

step "1. a start without a key file is refused"
code=0; "$bridge" </dev/null >"$log" 2>&1 || code=$?
[[ $code == 1 ]] || fail "code $code, expected 1"
grep -q "init-key" "$log" || fail "the text does not name init-key"
[[ ! -e "$XDG_STATE_HOME/agettalk/bridge-key" ]] || fail "a key file was made"
[[ ! -e "$XDG_DATA_HOME/agettalk" ]] || fail "the data directory was made"
echo "refused with code 1, no key file, no data directory"

step "2. init-key"
on_tty "$bridge init-key" "$pass" "$pass" || fail "init-key failed"
[[ "$(stat -c %a "$XDG_STATE_HOME/agettalk/bridge-key")" == 600 ]] || fail "key file mode"

step "3. a start without a terminal waits; a wrong passphrase, then the right one"
start_bridge
wait_log "WAITING FOR THE PASSPHRASE"
[[ "$(sockets)" == 1 ]] || fail "expected the unlock socket"
code=0; out="$("$admin" status 2>&1)" || code=$?
echo "$out"
[[ $code == 4 ]] || fail "status while waiting: code $code, expected 4"
grep -q "비밀번호 대기 중" <<<"$out" || fail "status does not say that it waits for the passphrase"
[[ "$(find "$XDG_RUNTIME_DIR/agettalk" -name 'admin-*.sock' 2>/dev/null | wc -l)" == 0 ]] \
  || fail "the admin channel is open while the key is locked"
# No core dumps before the passphrase: soft core limit 0, and not dumpable (its /proc files
# belong to root).
grep -qE '^Max core file size +0 ' "/proc/$pid/limits" || fail "the core limit is not 0"
[[ "$(stat -c %u "/proc/$pid/environ")" == 0 ]] || fail "the waiting Bridge is still dumpable"
! cat "/proc/$pid/environ" >/dev/null 2>&1 || fail "the same account can read the waiting Bridge's memory files"
# A second start for the same data directory: refused at once, the first one untouched.
code=0; second="$(timeout 20 "$bridge" </dev/null 2>&1)" || code=$?
echo "$second"
[[ $code == 1 ]] || fail "a second waiting start: code $code, expected 1"
grep -q "already waits" <<<"$second" || fail "the second start does not say that one waits"
[[ "$(sockets)" == 1 ]] || fail "the first one's socket is gone"
code=0; "$admin" status >/dev/null 2>&1 || code=$?
[[ $code == 4 ]] || fail "status after the second start: code $code, expected 4 (still waiting)"
# No usable runtime folder: the real reason (5), not "nobody waits" (1), and nothing is asked.
code=0; out="$(XDG_RUNTIME_DIR= "$admin" unlock-keys </dev/null 2>&1)" || code=$?
echo "$out"
[[ $code == 5 ]] || fail "unlock-keys without XDG_RUNTIME_DIR: code $code, expected 5"
grep -q "XDG_RUNTIME_DIR" <<<"$out" || fail "the reason is not named"
code=0; out="$(on_tty "$admin unlock-keys" "$wrong")" || code=$?
echo "$out"
[[ $code == 1 ]] || fail "wrong passphrase: unlock-keys code $code, expected 1"
kill -0 "$pid" || fail "the Bridge ended after a wrong passphrase"
grep -q "wrong passphrase" "$log" || fail "the Bridge did not report the wrong passphrase"
on_tty "$admin unlock-keys" "$pass" || fail "the right passphrase was not accepted"
wait_log "bridgeId:"
grep -q -- "$pass" "$log" && fail "the passphrase is in the Bridge's output"
grep -q -- "$wrong" "$log" && fail "the wrong passphrase is in the Bridge's output"

step "4. an admin round trip"
"$admin" status || fail "status failed"

# Runs the CLI; fails unless its code is `$1`. Its output is in $out.
expect() {
  local want="$1"; shift
  code=0; out="$("$admin" "$@" 2>&1)" || code=$?
  echo "$out"
  [[ $code == "$want" ]] || fail "agettalk-admin $*: code $code, expected $want"
}

step "4a. network settings"
expect 0 network
grep -q "저장된 설정" <<<"$out" || fail "network shows no saved settings"
grep -q "같은 네트워크 접속: 끔" <<<"$out" || fail "same-network access is not off at first"
grep -q "Windows" <<<"$out" && fail "a Linux text names Windows"
expect 1 network set --lan off
grep -q "저장된 설정과 같습니다" <<<"$out" || fail "an unchanged save was not refused"
# Turning it on asks for words: refused without a terminal before connecting. A bad port is
# refused once the saved settings are read.
expect 2 network set --lan on --address 10.0.0.1
expect 2 network set --service-port 80
grep -q "1024~65535" <<<"$out" || fail "a bad port was not explained"
addr="$("$admin" network | sed -n '/--address로 고름/,/^[^ ]/p' | grep -oE '^  [0-9.]+$' | head -n 1 | tr -d ' ' || true)"
if [[ -n "$addr" ]]; then
  code=0; out="$(PROMPT_RE='^> ' on_tty "$admin network set --lan on --address $addr" "같은 네트워크 아님")" || code=$?
  echo "$out"
  [[ $code == 1 ]] || fail "wrong words: code $code, expected 1"
  expect 0 network
  grep -q "같은 네트워크 접속: 끔" <<<"$out" || fail "saved after wrong words"
  code=0; out="$(PROMPT_RE='^> ' on_tty "$admin network set --lan on --address $addr" "같은 네트워크")" || code=$?
  echo "$out"
  [[ $code == 0 ]] || fail "turning same-network access on: code $code, expected 0"
  expect 0 network
  grep -q "같은 네트워크 접속: 켬" <<<"$out" || fail "same-network access was not saved"
  grep -q "사설 주소: $addr" <<<"$out" || fail "the address was not saved"
  code=0; "$admin" network set --pairing-port 20444 </dev/null >/dev/null 2>&1 || code=$?
  [[ $code == 2 ]] || fail "a port change with access on, without a terminal: code $code, expected 2"
  expect 0 network set --lan off
  expect 0 network
  grep -q "같은 네트워크 접속: 끔" <<<"$out" || fail "same-network access was not turned off"
else
  echo "NOTE: the container lists no private address; same-network access on was not checked"
fi
expect 0 network set --service-port 20443 --name e2e-bridge
expect 0 network set --service-port 18443 --default-name
# Confirmed saves: the mark made before each transmission was cleared again (no note, no .tmp);
# the note's lock file stays, private to this account.
notes="$(find "$XDG_RUNTIME_DIR/agettalk" -name 'cli-unclear-*' ! -name '*.lock' | wc -l)"
[[ $notes == 0 ]] || fail "a note of unclear results was left after confirmed saves"
lockf="$(find "$XDG_RUNTIME_DIR/agettalk" -name 'cli-unclear-*.lock' | head -n 1)"
[[ -n "$lockf" && "$(stat -c '%a' "$lockf")" == 600 ]] || fail "the note's lock file is missing or not 0600"

step "4b. the emergency lock: no loosening while locked, then unlock by its number"
# The lock is in effect at once; code 3 says its save is still pending. Wait for the save.
code=0; out="$("$admin" lock 2>&1)" || code=$?
echo "$out"
[[ $code == 0 || $code == 3 ]] || fail "lock: code $code, expected 0 or 3"
for _ in $(seq 1 50); do
  out="$("$admin" status 2>&1)" || true
  grep -q "저장 중" <<<"$out" || break
  sleep 0.2
done
expect 0 status
number="$(grep -oE '(#[0-9]+)' <<<"$out" | head -n 1 | tr -dc '0-9')"
[[ -n "$number" ]] || fail "status shows no lock number"
if [[ -n "$addr" ]]; then
  code=0; out="$(on_tty "$admin network set --lan on --address $addr")" || code=$?
  echo "$out"
  [[ $code == 1 ]] || fail "same-network access on while locked: code $code, expected 1"
  grep -q "긴급 차단 중" <<<"$out" || fail "the refusal does not name the lock"
fi
expect 2 unlock --epoch "$number"
code=0; out="$(on_tty "$admin unlock --epoch $((number + 1))")" || code=$?
echo "$out"
[[ $code == 1 ]] || fail "unlock with another number: code $code, expected 1"
code=0; out="$(PROMPT_RE='입력하세요: ' on_tty "$admin unlock --epoch $number" "$number")" || code=$?
echo "$out"
[[ $code == 0 ]] || fail "unlock: code $code, expected 0"
expect 0 status
grep -q "해제 상태" <<<"$out" || fail "still locked after the unlock"

step "4c. pairing, devices and permissions"
expect 0 pairing start
expect 0 pairing show
expect 0 pairing cancel
expect 0 devices
expect 1 device permission 0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b room.create off
grep -q "기기 목록에" <<<"$out" || fail "an unknown device was not named"
code=0; "$admin" device permission 0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b room.create on </dev/null >/dev/null 2>&1 || code=$?
[[ $code == 2 ]] || fail "a grant without a terminal: code $code, expected 2"
expect 2 device permission 0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b room.read on

step "5. SIGTERM stops it cleanly"
stop_bridge 0
[[ "$(sockets)" == 0 ]] || fail "the unlock socket was left behind"

step "6. a restart, unlocked again (after change-passphrase while it waits)"
start_bridge
wait_log "WAITING FOR THE PASSPHRASE"
code=0; "$admin" unlock-keys </dev/null >/dev/null 2>&1 || code=$?
[[ $code == 2 ]] || fail "unlock-keys without a terminal: code $code, expected 2"
new_pass='e2e another horse battery'
on_tty "$bridge change-passphrase" "$pass" "$new_pass" "$new_pass" || fail "change-passphrase failed"
code=0; out="$(on_tty "$admin unlock-keys" "$pass")" || code=$?
echo "$out"
[[ $code == 1 ]] || fail "the old passphrase after change-passphrase: code $code, expected 1"
kill -0 "$pid" || fail "the Bridge ended after the old passphrase"
pass="$new_pass"
on_tty "$admin unlock-keys" "$pass" || fail "the new passphrase did not unlock the waiting Bridge"
wait_log "bridgeId:"
grep -q "FIRST RUN" "$log" && fail "the restart made a new identity"
"$admin" status >/dev/null || fail "status after the restart failed"
stop_bridge 0

step "7. SIGTERM while waiting for the passphrase"
start_bridge
wait_log "WAITING FOR THE PASSPHRASE"
stop_bridge 1
grep -q "Nothing was opened" "$log" || fail "no 'Nothing was opened'"
[[ "$(sockets)" == 0 ]] || fail "the unlock socket was left behind"
code=0; on_tty "$admin unlock-keys" >/dev/null || code=$?
[[ $code == 1 ]] || fail "unlock-keys with nobody waiting: code $code, expected 1"

# Runs "$1; echo code=$?; stty -a" on a pseudo terminal, waits for the prompt $2, does $3 (a
# function name) once it is there, and prints the output. The terminal's echo flag after the
# program shows whether it put the terminal back.
interrupt_at_prompt() {
  local cmd="$1" prompt="$2" action="$3"
  local out="$root/int.out" in="$root/int.in"
  rm -f "$out" "$in"; mkfifo "$in"
  SHELL=/bin/bash script -qefc "$cmd; echo code=\$?; stty -a" /dev/null <"$in" >"$out" 2>&1 &
  local spid=$! waited=0
  exec 8>"$in"
  until tr -d '\r' <"$out" | grep -q -- "$prompt"; do
    sleep 0.2; waited=$((waited + 1))
    [[ $waited -lt 300 ]] || { exec 8>&-; kill "$spid" 2>/dev/null; cat "$out"; return 99; }
  done
  sleep 0.3
  "$action"
  local started=$SECONDS
  wait "$spid" || true
  exec 8>&-
  tr -d '\r' <"$out"
  echo "took=$((SECONDS - started))"
}
echo_is_on() { grep -qE '(^| )echo( |$)' <<<"$1"; }
# The process name only (15 characters, exact): -f would also match `script`'s command line.
term_recover() { pkill -TERM -x agettalk-bridge || fail "no recover process to signal"; }
ctrl_c() { printf 'half typed\003' >&8; }

step "8. SIGTERM at recover's passphrase: ends at once, echo back on"
out="$(interrupt_at_prompt "$bridge recover" "assphrase: " term_recover)"
echo "$out"
grep -q "^code=1$" <<<"$out" || fail "recover after SIGTERM at the passphrase: expected code 1"
grep -q "Nothing was opened" <<<"$out" || fail "recover does not say that nothing was opened"
took="$(sed -n 's/^took=//p' <<<"$out")"
[[ "$took" -lt 10 ]] || fail "recover took ${took} s to end after SIGTERM (the 20 s limit?)"
echo_is_on "$out" || fail "the terminal was left without echo after recover"

step "9. Ctrl-C at unlock-keys' question: code 1, echo back on"
start_bridge
wait_log "WAITING FOR THE PASSPHRASE"
out="$(interrupt_at_prompt "$admin unlock-keys" "비밀번호: " ctrl_c)"
echo "$out"
grep -q "^code=1$" <<<"$out" || fail "unlock-keys after Ctrl-C: expected code 1"
grep -q "보내지 않았습니다" <<<"$out" || fail "unlock-keys does not say that nothing was sent"
echo_is_on "$out" || fail "the terminal was left without echo after unlock-keys"
kill -0 "$pid" || fail "the Bridge ended after an interrupted unlock-keys"
grep -q "wrong passphrase" "$log" && fail "the interrupted question sent something"
stop_bridge 1

printf '\nALL E2E STEPS PASSED\n'
