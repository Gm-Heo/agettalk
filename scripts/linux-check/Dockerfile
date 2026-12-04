# Local Linux check environment for the Bridge (not CI). Used by scripts/linux-check.sh.
# Built from stdin without a build context, so nothing from the repository is copied in.
# The source is mounted read-only at /src; CARGO_HOME and CARGO_TARGET_DIR live in named volumes.
# Same Rust release as the Windows host (rustc 1.100.1, 2026-12-04).
FROM rust:1.100.1-slim-bookworm

# gcc and libc6-dev come with the slim image. bash and zsh run the PTY tests of S11
# (crates/bridge-pty/tests/unix_shells.rs; AGETTALK_PTY_REQUIRE_ZSH below makes a missing zsh fail).
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash zsh procps \
 && rm -rf /var/lib/apt/lists/* \
 && rustup component add clippy rustfmt

# Compile checks of the macOS-only code in crates/bridge-os (no C code there, so no Apple SDK
# is needed): cargo clippy --target aarch64-apple-darwin -p bridge-os --all-targets
RUN rustup target add aarch64-apple-darwin

# Tests run as an ordinary user, as the Bridge would (root skips permission checks). The volume
# mount points are created here with this owner, so new named volumes start out owned by it.
RUN useradd --create-home --uid 1000 --shell /bin/bash agt \
 && mkdir -p /cargo-home /target /work/tmp /work/agettalk-tests \
 && chown agt:agt /cargo-home /target /work/tmp /work/agettalk-tests \
 && chmod 0700 /work/tmp /work/agettalk-tests

# The per-user runtime folder that systemd would make (/run/user/1000, 0700): the admin socket
# goes there (bridge-admin, design 2.4). setpriv (util-linux) runs the cross-account tests of
# scripts/linux-check/cross-account.sh as either account.
RUN install -d -m 0700 -o agt -g agt /work/run && command -v setpriv

# Second-account fixtures for crates/bridge-os/tests/foreign.rs: only root can make entries that
# another account owns, so they are made here. uid 1001 is the "other" account. root-0711 is a
# folder the tests may go through but not read, like /home on some systems.
RUN useradd --no-create-home --uid 1001 --shell /usr/sbin/nologin agt2 \
 && f=/work/fixtures && mkdir -m 0755 $f && cd $f \
 && mkdir -m 0755 root-0755 root-sticky root-group-w root-other-w root-0711 \
 && chmod 1777 root-sticky && chmod 0775 root-group-w && chmod 0777 root-other-w \
 && chmod 0711 root-0711 \
 && mkdir -m 0755 foreign-0755 && mkdir -m 1777 foreign-sticky && mkdir -m 0700 foreign-private \
 && chown agt2:agt2 foreign-0755 foreign-sticky foreign-private \
 && for d in root-0755 root-sticky root-group-w root-other-w root-0711 foreign-0755 foreign-sticky; do \
      mkdir -m 0700 $d/mine && chown agt:agt $d/mine; done \
 && mkdir -m 0700 mine-mixed && cd mine-mixed \
 && install -m 0600 -o agt -g agt /dev/null mine-file \
 && install -m 0600 -o agt2 -g agt2 /dev/null foreign-file \
 && install -m 0644 -o agt2 -g agt2 /dev/null foreign-readable \
 && install -m 0600 -o root -g root /dev/null root-file \
 && mkdir -m 0700 foreign-dir && chown agt2:agt2 foreign-dir \
 && ln -s mine-file foreign-link && chown -h agt2:agt2 foreign-link \
 && chown agt:agt $f/mine-mixed \
 && mkdir -m 0700 $f/mine-readable && cd $f/mine-readable \
 && printf 'abc' > foreign-content && chown agt2:agt2 foreign-content && chmod 0644 foreign-content \
 && printf 'abc' > root-content && chmod 0644 root-content \
 && chown agt:agt $f/mine-readable

ENV CARGO_HOME=/cargo-home \
    CARGO_TARGET_DIR=/target \
    CARGO_BUILD_JOBS=2 \
    CARGO_PROFILE_DEV_DEBUG=0 \
    CARGO_PROFILE_TEST_DEBUG=0 \
    CARGO_INCREMENTAL=0 \
    CARGO_TERM_COLOR=never \
    TMPDIR=/work/tmp \
    AGETTALK_TEST_ROOT=/work/agettalk-tests \
    XDG_RUNTIME_DIR=/work/run \
    AGETTALK_OS_FIXTURES=/work/fixtures \
    AGETTALK_OS_OTHER_UID=1001 \
    AGETTALK_PTY_REQUIRE_ZSH=1

USER agt
WORKDIR /src
