#!/usr/bin/env bash
# Linux packages of the AGETTALK Bridge (docs/design/unix-bridge.md S9, docs/LINUX-ko.md):
#   agettalk-bridge-<version>-linux-<x64|arm64>.tar.gz   per-account install (install.sh, no root)
#   agettalk-bridge_<version>_<amd64|arm64>.deb          system-wide programs and user unit
# Unsigned development builds. Only tar and dpkg-deb are used (no other packaging tools).
#
# Run it on the Linux machine itself (the build is native: the packages are for this machine's
# CPU), or in the container of scripts/linux-check.sh (`scripts/linux-check.sh package`).
#
#   scripts/package-linux.sh [--out DIR] [--jobs N] [--no-build] [--no-deb]
#     --out DIR    where the packages go (default <repo>/dist/linux)
#     --jobs N     cargo build -j N (default: cargo's own; use 1 on a machine with little memory)
#     --no-build   package the release binaries that are already in the target folder
#     --no-deb     only the tar.gz (for a machine without dpkg-deb)
#
# Needs: cargo (Rust >= the workspace's rust-version), a C compiler (gcc or clang) and the C
# library headers (Debian/Ubuntu: build-essential), tar, gzip, and dpkg-deb for the .deb. No
# OpenSSL: SQLCipher uses its bundled libtomcrypt. The first build downloads the crates in
# Cargo.lock unless they are in the cargo cache.
#
# aarch64 (arm64): run this script on an aarch64 Linux machine; it builds and names the packages
# for that CPU. Cross-building from x86_64 is not supported by this script (it would need the
# aarch64-unknown-linux-gnu Rust target, an aarch64 C cross compiler for SQLCipher, ring and the
# other C parts, and the matching linker settings) and was never tried.
set -euo pipefail
# The modes in the packages must not depend on the caller's umask (077 would make every generated
# file 0600 and every folder 0700). Every file and folder of both packages is also set explicitly
# below.
umask 022

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$root/dist/linux"
jobs=()
build=1
deb=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) out="${2:?--out needs a folder}"; shift ;;
    --jobs) jobs=(-j "${2:?--jobs needs a number}"); shift ;;
    --no-build) build=0 ;;
    --no-deb) deb=0 ;;
    -h | --help) sed -n '2,25p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

die() { printf '\n[error] %s\n' "$1" >&2; exit 1; }
[[ "$(uname -s)" == Linux ]] || die "Linux only (this is $(uname -s)). On Windows use scripts/linux-check.sh package."

case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 name_arch=x64 deb_arch=amd64 ;;
  aarch64 | arm64) arch=aarch64 name_arch=arm64 deb_arch=arm64 ;;
  *) die "unsupported CPU: $(uname -m)" ;;
esac

# awk reads to the end (no `exit`): an early exit would end tr with SIGPIPE under pipefail.
version="$(tr -d '\r' < "$root/Cargo.toml" | awk '
  /^\[/ { s = ($0 == "[workspace.package]") }
  s && !done && /^version[ \t]*=/ { sub(/^[^"]*"/, ""); sub(/".*$/, ""); print; done = 1 }')"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "cannot read the version from Cargo.toml: '$version'"
commit="${AGETTALK_COMMIT:-$(git -C "$root" describe --always --dirty 2>/dev/null || echo unknown)}"
target="${CARGO_TARGET_DIR:-$root/target}"
bin="$target/release"

if [[ $build == 1 ]]; then
  command -v cargo >/dev/null || die "cargo not found (https://rustup.rs, docs/LINUX-ko.md)"
  # Debug information of the standard library out, symbol names kept (readable panics).
  (cd "$root" && CARGO_PROFILE_RELEASE_STRIP=debuginfo \
    cargo build --release --locked ${jobs[@]+"${jobs[@]}"} -p bridge-daemon -p bridge-admin-cli) \
    || die "cargo build failed"
fi
for p in agettalk-bridge agettalk-admin; do
  [[ -x "$bin/$p" ]] || die "$bin/$p is missing (build first, or leave out --no-build)"
done

# The newest glibc symbol version the programs need, and the shared libraries they load.
glibc_need() {
  grep -aoE 'GLIBC_2\.[0-9]+(\.[0-9]+)?' "$@" | sed 's/.*GLIBC_//' | sort -uV | tail -n 1
}
glibc="$(glibc_need "$bin/agettalk-bridge" "$bin/agettalk-admin")"
[[ -n "$glibc" ]] || die "could not find the glibc version the programs need"
libs="$(ldd "$bin/agettalk-bridge" "$bin/agettalk-admin" 2>/dev/null | awk '/=>/ {print $1} /ld-linux/ {print $1}' | sed 's|.*/||' | sort -u)"
for l in $libs; do
  case "$l" in
    libc.so.6 | libm.so.6 | libpthread.so.0 | libdl.so.2 | librt.so.1 | libgcc_s.so.1 | ld-linux-*.so.*) ;;
    *) die "unexpected shared library $l (only glibc and libgcc_s are expected; no OpenSSL)" ;;
  esac
done
deps="libc6 (>= $glibc)"
grep -qx 'libgcc_s.so.1' <<<"$libs" && deps="$deps, libgcc-s1 | libgcc1"

# Smoke test: both programs load and run here. Nothing is started or opened: the CLI prints its
# help, and the Bridge refuses an unknown argument with its usage text and code 2.
"$bin/agettalk-admin" --help >/dev/null || die "agettalk-admin --help failed"
code=0; "$bin/agettalk-bridge" --no-such-option >/dev/null 2>&1 || code=$?
[[ $code == 2 ]] || die "agettalk-bridge did not answer an unknown option with its usage (code $code)"

mkdir -p "$out"
stage="$(mktemp -d "${TMPDIR:-/tmp}/agettalk-pack.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
epoch="${SOURCE_DATE_EPOCH:-$(date +%s)}"
built="$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)"

# The unit, for a program folder (`@LIBDIR@`) and with or without a documentation line.
unit() { # unit <libdir> <documentation URI or empty>
  local doc=""
  [[ -n "$2" ]] && doc="Documentation=$2"
  # tr: a checkout with CRLF endings (Windows) must not put \r into the unit.
  tr -d '\r' <"$root/installers/linux/agettalk-bridge.service.in" \
    | sed -e "s|@LIBDIR@|$1|g" -e "s|@DOCLINE@|$doc|" \
    | awk 'NF || prev_nf { print } { prev_nf = NF }'
}

info() { # BUILD-INFO.txt
  cat <<TXT
AGETTALK Bridge $version for Linux $arch. UNSIGNED DEVELOPMENT BUILD (no signature, not a release).
Source: $commit
Built: $built on $(uname -sr) with $(rustc --version 2>/dev/null || echo 'rustc ?')
Needs: glibc >= $glibc (check with: ldd --version), libgcc_s. No OpenSSL.
SHA-256:
  $(sha256sum "$bin/agettalk-bridge" | cut -d' ' -f1)  agettalk-bridge
  $(sha256sum "$bin/agettalk-admin" | cut -d' ' -f1)  agettalk-admin
Guide: LINUX-ko.md (docs/LINUX-ko.md in the source).
TXT
}

docs=(README.md LICENSE-MIT LICENSE-APACHE THIRD_PARTY.md)

# --- tar.gz ------------------------------------------------------------------------------------
tname="agettalk-bridge-$version-linux-$name_arch"
t="$stage/$tname"
mkdir -p "$t/bin" "$t/third_party/oracledb"
install -m 0755 "$bin/agettalk-bridge" "$bin/agettalk-admin" "$t/bin/"
install -m 0755 "$root/installers/linux/install.sh" "$t/install.sh"
unit "%h/.local/lib/agettalk" "" > "$t/agettalk-bridge.service"
install -m 0644 "$root/docs/LINUX-ko.md" "$t/LINUX-ko.md"
for f in "${docs[@]}"; do install -m 0644 "$root/$f" "$t/$f"; done
install -m 0644 "$root/third_party/oracledb/"{LICENSE.txt,NOTICE.txt} "$t/third_party/oracledb/"
printf '%s\n' "$arch" > "$t/ARCH"
info > "$t/BUILD-INFO.txt"
chmod 0644 "$t/agettalk-bridge.service" "$t/ARCH" "$t/BUILD-INFO.txt"
find "$t" -type d -exec chmod 0755 {} +
tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
  -czf "$out/$tname.tar.gz" "$tname"
echo "built: $out/$tname.tar.gz"

# --- .deb --------------------------------------------------------------------------------------
if [[ $deb == 1 ]]; then
  command -v dpkg-deb >/dev/null || die "dpkg-deb not found (use --no-deb for the tar.gz only)"
  d="$stage/deb"
  doc="$d/usr/share/doc/agettalk-bridge"
  mkdir -p "$d/DEBIAN" "$d/usr/lib/agettalk" "$d/usr/bin" "$d/usr/lib/systemd/user" "$doc/third_party/oracledb"
  install -m 0755 "$bin/agettalk-bridge" "$bin/agettalk-admin" "$d/usr/lib/agettalk/"
  ln -s ../lib/agettalk/agettalk-bridge "$d/usr/bin/agettalk-bridge"
  ln -s ../lib/agettalk/agettalk-admin "$d/usr/bin/agettalk-admin"
  unit /usr/lib/agettalk "file:///usr/share/doc/agettalk-bridge/LINUX-ko.md" \
    > "$d/usr/lib/systemd/user/agettalk-bridge.service"
  install -m 0644 "$root/docs/LINUX-ko.md" "$doc/LINUX-ko.md"
  for f in "${docs[@]}"; do install -m 0644 "$root/$f" "$doc/$f"; done
  install -m 0644 "$root/third_party/oracledb/"{LICENSE.txt,NOTICE.txt} "$doc/third_party/oracledb/"
  info > "$doc/BUILD-INFO.txt"
  cat > "$doc/copyright" <<TXT
AGETTALK Bridge. Licensed under MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE).
Third-party components and their licenses: THIRD_PARTY.md, third_party/oracledb/.
TXT
  # Explicit modes: the two programs 0755, every other file 0644, every folder 0755.
  find "$d/usr" -type f -exec chmod 0644 {} +
  chmod 0755 "$d/usr/lib/agettalk/agettalk-bridge" "$d/usr/lib/agettalk/agettalk-admin"
  find "$d" -type d -exec chmod 0755 {} +
  size="$(du -sk "$d/usr" | cut -f1)"
  cat > "$d/DEBIAN/control" <<CTL
Package: agettalk-bridge
Version: $version
Architecture: $deb_arch
Maintainer: AGETTALK development build <noreply@example.invalid>
Installed-Size: $size
Depends: $deps
Section: net
Priority: optional
Description: AGETTALK Bridge for a headless Linux machine (unsigned development build)
 agettalk-bridge (the Bridge) and agettalk-admin (its command-line admin tool), with a
 systemd user unit (/usr/lib/systemd/user/agettalk-bridge.service) that is installed but
 not enabled for anyone. Each account that runs the Bridge creates its own key file
 (agettalk-bridge init-key) and enables the unit itself; after every start the Bridge waits
 for 'agettalk-admin unlock-keys'. Installing, updating or removing this package never
 starts, stops or enables anything, never touches any account's data, key file or rollback
 records, and never changes a firewall. Guide: /usr/share/doc/agettalk-bridge/LINUX-ko.md.
CTL
  (cd "$d" && find usr -type f -print0 | sort -z | xargs -0 md5sum) > "$d/DEBIAN/md5sums"
  chmod 0644 "$d/DEBIAN/control" "$d/DEBIAN/md5sums"
  dname="agettalk-bridge_${version}_$deb_arch.deb"
  SOURCE_DATE_EPOCH="$epoch" dpkg-deb --root-owner-group -Zxz --build "$d" "$out/$dname" >/dev/null
  echo "built: $out/$dname"
fi

# Checksums of everything in the output folder.
(cd "$out" && sha256sum agettalk-bridge* > SHA256SUMS)
echo
echo "glibc needed: >= $glibc   libraries: $(tr '\n' ' ' <<<"$libs")"
echo "SHA256SUMS:"
sed 's/^/  /' "$out/SHA256SUMS"
ls -l "$out"
