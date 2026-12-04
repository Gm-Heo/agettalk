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

# Runs a command on a pseudo terminal (`script`) and types each answer once its prompt (text
# ending in ": ") has appeared, so that the prompt's TCSAFLUSH can't drop it. Prints the output;
# returns the command's code.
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
    until [[ "$(tr -d '\r' <"$out" | grep -o 'assphrase: \|비밀번호: ' | wc -l)" -ge "$seen" ]]; do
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
[[ "$(find "$XDG_RUNTIME_DIR/agettalk" -name 'admin-*.sock' 2>/dev/null | wc -l)" == 0 ]] \
  || fail "the admin channel is open while the key is locked"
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

step "5. SIGTERM stops it cleanly"
stop_bridge 0
[[ "$(sockets)" == 0 ]] || fail "the unlock socket was left behind"

step "6. a restart, unlocked again"
start_bridge
wait_log "WAITING FOR THE PASSPHRASE"
code=0; "$admin" unlock-keys </dev/null >/dev/null 2>&1 || code=$?
[[ $code == 2 ]] || fail "unlock-keys without a terminal: code $code, expected 2"
on_tty "$admin unlock-keys" "$pass" || fail "the second unlock failed"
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

printf '\nALL E2E STEPS PASSED\n'
