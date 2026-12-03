#!/usr/bin/env bash
# agettalk macos package (see installers/unix-bridge.sh and docs/BUILDING.md). Status: 미검증.
set -euo pipefail
AGT_OS=macos
AGT_UNAME=Darwin
source "$(dirname "${BASH_SOURCE[0]}")/../unix-bridge.sh"
