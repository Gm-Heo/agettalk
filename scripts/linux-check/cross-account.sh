#!/usr/bin/env bash
# Admin and unlock socket tests across two accounts (bridge-admin, docs/design/unix-bridge.md S6,
# S7). Run only through `scripts/linux-check.sh cross-account`, which starts the
# agettalk-linux-check container as root. Root only creates the shared folders; the build and all
# test processes run as ordinary accounts (setpriv): uid 1000 (agt, the owner) and uid 1001 (agt2,
# the other account). Both sides of each pair run at the same time, and each side passes only if
# its test binary reports exactly one test run and passed (a filter that matches nothing, or a
# skipped test, is a failure).
set -euo pipefail

if [[ "$(id -u)" != 0 || ! -d /work/fixtures ]]; then
  echo "run this through scripts/linux-check.sh cross-account" >&2
  exit 1
fi

owner=(setpriv --reuid=1000 --regid=1000 --init-groups env HOME=/home/agt)
other=(setpriv --reuid=1001 --regid=1001 --clear-groups env HOME=/nonexistent)

out="$("${owner[@]}" cargo test --locked -p bridge-admin --lib --no-run 2>&1)" || {
  printf '%s\n' "$out"
  exit 1
}
bin="$(printf '%s\n' "$out" | sed -n 's/.*Executable unittests src\/lib\.rs (\(.*\))$/\1/p' | tail -n 1)"
if [[ ! -x "$bin" ]]; then
  printf 'no test binary found in:\n%s\n' "$out" >&2
  exit 1
fi

logs=/work/cross-logs
install -d -m 0700 -o root -g root "$logs"
export AGETTALK_REQUIRE_ALL=1

# One test as one account. Passes only with exit code 0 and "1 passed; 0 failed" in its summary.
run_one() {
  local test="$1" log="$2"
  shift 2
  local code=0
  "$@" "$bin" --exact "$test" --nocapture >"$log" 2>&1 || code=$?
  sed "s/^/  [$test] /" "$log"
  if [[ $code != 0 ]]; then
    echo "  [$test] exit code $code" >&2
    return 1
  fi
  if ! grep -q '^test result: ok\. 1 passed; 0 failed;' "$log"; then
    echo "  [$test] did not report exactly one passed test" >&2
    return 1
  fi
}

# Both sides of one pair at once, each in a new shared folder. Root-owned and sticky, like /tmp:
# each account can make its own entries, and nobody can remove or rename another's.
pair() {
  local name="$1" owner_test="$2" other_test="$3" status=0
  local shared="/work/cross-account/$name"
  install -d -m 0755 -o root -g root /work/cross-account
  rm -rf "$shared"
  install -d -m 1777 -o root -g root "$shared"
  AGETTALK_ADMIN_CROSS_DIR="$shared" run_one "$other_test" "$logs/$name-other.log" "${other[@]}" &
  local other_pid=$!
  AGETTALK_ADMIN_CROSS_DIR="$shared" run_one "$owner_test" "$logs/$name-owner.log" "${owner[@]}" \
    || status=1
  wait "$other_pid" || status=1
  if [[ $status == 0 ]]; then echo "cross-account $name: both sides passed"; fi
  return $status
}

status=0
pair admin transport::unix::tests::cross_account_owner_side \
  transport::unix::tests::cross_account_other_side || status=1
pair unlock unlock::tests::cross_account_unlock_owner_side \
  unlock::tests::cross_account_unlock_other_side || status=1
if [[ $status == 0 ]]; then echo "cross-account: all passed"; else echo "cross-account: FAILED" >&2; fi
exit "$status"
