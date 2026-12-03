# Shared helpers for the installers/*/build.sh scripts. Source it; do not run it.
# English comments, Korean messages for the person running the build.

# Repository root (two levels above this file).
AGT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

agt_die() { # agt_die <exit code> <message>
  printf '\n[오류] %s\n' "$2" >&2
  exit "$1"
}

agt_need() { # agt_need <command> <hint>
  command -v "$1" >/dev/null 2>&1 || agt_die 1 "$1 을(를) 찾을 수 없습니다. $2"
}

# The [workspace.package] version of the root Cargo.toml.
agt_version() {
  local v
  v="$(tr -d '\r' < "$AGT_ROOT/Cargo.toml" | awk '
    /^\[/ { s = ($0 == "[workspace.package]") }
    s && /^version[ \t]*=/ { sub(/^[^"]*"/, ""); sub(/".*$/, ""); print; exit }')"
  [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] \
    || agt_die 1 "Cargo.toml의 [workspace.package] version을 읽지 못했습니다: '$v'"
  printf '%s' "$v"
}

# x64 or arm64, matching the release asset names in docs/RELEASING.md.
agt_arch() {
  case "$(uname -m)" in
    x86_64 | amd64) printf 'x64' ;;
    arm64 | aarch64) printf 'arm64' ;;
    *) agt_die 1 "지원하지 않는 CPU 아키텍처입니다: $(uname -m)" ;;
  esac
}

agt_sha256() { # prints the lowercase hex digest of one file
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
  else agt_die 1 'sha256sum 또는 shasum이 필요합니다.'
  fi
}

# Rewrites <dir>/SHA256SUMS over every agettalk-* file in <dir> and prints it.
agt_write_sums() {
  local dir="$1" f sums=""
  for f in "$dir"/agettalk-*; do
    [[ -f "$f" ]] || continue
    sums+="$(agt_sha256 "$f")  $(basename "$f")"$'\n'
  done
  printf '%s' "$sums" > "$dir/SHA256SUMS"
  printf '\nSHA256SUMS: %s\n' "$dir/SHA256SUMS"
  printf '  %s\n' "$(cat "$dir/SHA256SUMS")"
}

# Default locations, overridable from the environment.
AGT_OUT="${AGT_OUT:-$AGT_ROOT/dist}"
AGT_TARGET="${CARGO_TARGET_DIR:-$AGT_ROOT/target}"
