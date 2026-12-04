#!/usr/bin/env bash
# Admin socket tests across two accounts (bridge-admin, docs/design/unix-bridge.md S6). Run only
# through `scripts/linux-check.sh cross-account`, which starts the agettalk-linux-check container
# as root. Root only creates the shared folder; the build and both test processes run as
# ordinary accounts (setpriv): uid 1000 (agt, the owner) and uid 1001 (agt2, the other account).
# Both sides of the test run at the same time and must both pass.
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

# Root-owned and sticky, like /tmp: each account can make its own entries, and nobody can remove
# or rename another's.
shared=/work/cross-account
install -d -m 1777 -o root -g root "$shared"
export AGETTALK_ADMIN_CROSS_DIR="$shared" AGETTALK_REQUIRE_ALL=1

status=0
"${other[@]}" "$bin" --exact transport::unix::tests::cross_account_other_side --nocapture &
other_pid=$!
"${owner[@]}" "$bin" --exact transport::unix::tests::cross_account_owner_side --nocapture || status=1
wait "$other_pid" || status=1
if [[ $status == 0 ]]; then echo "cross-account: both sides passed"; else echo "cross-account: FAILED" >&2; fi
exit "$status"
