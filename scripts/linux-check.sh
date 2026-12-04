#!/usr/bin/env bash
# Local Linux check for the Bridge workspace in Docker (not CI; docs/design/unix-bridge.md S0).
# Runs from Git Bash on Windows or from any shell with Docker. Needs a running Docker engine.
#
#   scripts/linux-check.sh                      cargo check of the workspace without the GUI
#   scripts/linux-check.sh test -p bridge-rooms cargo test with the given arguments
#   scripts/linux-check.sh cargo <args...>      any cargo command
#   scripts/linux-check.sh shell                interactive bash in the container
#   scripts/linux-check.sh cross-account        admin socket tests across two accounts (uid 1000
#                                               and 1001); the container starts as root for it
#   scripts/linux-check.sh e2e                  the Linux locked start end to end (S7): init-key,
#                                               unlock-keys, status, SIGTERM, and the CLI's owner
#                                               operations (S8); test folders only, no ports
#   scripts/linux-check.sh package              release build (-j 1) and the Linux packages (S9):
#                                               tar.gz and .deb into dist/linux/ of the repository
#   scripts/linux-check.sh pkg-test             install test of those packages in a fresh
#                                               container (image agettalk-pkg-test; as root, then
#                                               as ordinary accounts)
#   scripts/linux-check.sh --rebuild ...        rebuild the image first
#
# Source: mounted read-only at /src. Cargo registry and build output: the named volumes
# agettalk-cargo-home and agettalk-cargo-target (inside Docker's own disk image). Everything this
# script creates is named agettalk-*; it never touches other images, containers or volumes.
# Remove them with: docker volume rm agettalk-cargo-home agettalk-cargo-target; docker image rm agettalk-linux-check
set -euo pipefail

image=agettalk-linux-check
container=agettalk-linux-check
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"
# Docker Desktop on Windows wants a Windows path for the bind mount.
if repo_w="$(cd "$repo" && pwd -W 2>/dev/null)"; then repo="$repo_w"; fi
# Stop Git Bash from rewriting /src and the other container paths.
export MSYS_NO_PATHCONV=1

rebuild=0
if [[ "${1:-}" == "--rebuild" ]]; then rebuild=1; shift; fi

# The image is rebuilt when the Dockerfile changed (its hash is kept in a label). macOS has no
# sha256sum; shasum -a 256 prints the same.
if command -v sha256sum >/dev/null 2>&1; then hash=(sha256sum); else hash=(shasum -a 256); fi
want="$("${hash[@]}" "$here/linux-check/Dockerfile" | cut -c1-64)"
have="$(docker image inspect -f '{{index .Config.Labels "agettalk.dockerfile"}}' "$image" 2>/dev/null || true)"
if [[ $rebuild == 1 || "$have" != "$want" ]]; then
  # No build context: the Dockerfile comes from stdin.
  docker build --label "agettalk.dockerfile=$want" -t "$image" - <"$here/linux-check/Dockerfile"
fi

# An empty array and an empty "$@" are expanded as ${a[@]+"${a[@]}"} and ${1+"$@"}: bash 3.2
# (macOS) calls them unbound under set -u.
interactive=()
user=()
mounts=()
case "${1:-check}" in
  check)
    [[ $# -gt 0 ]] && shift
    cmd=(cargo check --locked --workspace --exclude agettalk-desktop --all-targets ${1+"$@"}) ;;
  test)
    shift
    cmd=(cargo test --locked ${1+"$@"}) ;;
  cargo)
    shift
    cmd=(cargo ${1+"$@"}) ;;
  shell)
    cmd=(bash); interactive=(-it) ;;
  cross-account)
    # Only root can start processes as two accounts. The script drops to each account with
    # setpriv before it builds or runs anything.
    cmd=(bash /src/scripts/linux-check/cross-account.sh); user=(--user 0) ;;
  e2e)
    # The locked start end to end: init-key, unlock-keys, status, SIGTERM (S7). Test folders only.
    cmd=(bash /src/scripts/linux-check/e2e-unlock.sh) ;;
  package)
    # The only writable mount of the repository: its dist/linux folder (ignored by git).
    mkdir -p "$here/../dist/linux"
    out="$repo/dist/linux"
    commit="$(git -C "$repo" describe --always --dirty 2>/dev/null || echo unknown)"
    mounts=(-v "$out:/out" -e "AGETTALK_COMMIT=$commit")
    cmd=(bash /src/scripts/package-linux.sh --out /out --jobs 1) ;;
  pkg-test)
    # A fresh container from its own small image; the packages read-only. Nothing is built.
    pkg_image=agettalk-pkg-test
    pkg_want="$("${hash[@]}" "$here/linux-check/Dockerfile.pkgtest" | cut -c1-64)"
    pkg_have="$(docker image inspect -f '{{index .Config.Labels "agettalk.dockerfile"}}' "$pkg_image" 2>/dev/null || true)"
    if [[ "$pkg_have" != "$pkg_want" ]]; then
      docker build --label "agettalk.dockerfile=$pkg_want" -t "$pkg_image" - <"$here/linux-check/Dockerfile.pkgtest"
    fi
    exec docker run --rm --name agettalk-pkg-test --memory 1g --user 0 \
      -v "$repo/dist/linux:/out:ro" -v "$repo/scripts/linux-check/pkg-test.sh:/pkg-test.sh:ro" \
      "$pkg_image" bash /pkg-test.sh ;;
  -h | --help)
    sed -n '2,22p' "${BASH_SOURCE[0]}"; exit 0 ;;
  *)
    echo "unknown command: $1 (use check, test, cargo, shell, cross-account, e2e, package, pkg-test)" >&2; exit 1 ;;
esac

exec docker run --rm ${interactive[@]+"${interactive[@]}"} ${user[@]+"${user[@]}"} --name "$container" \
  --memory 2800m \
  -v "$repo:/src:ro" \
  ${mounts[@]+"${mounts[@]}"} \
  -v agettalk-cargo-home:/cargo-home \
  -v agettalk-cargo-target:/target \
  "$image" "${cmd[@]}"
