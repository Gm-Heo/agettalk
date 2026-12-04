# Local Linux check environment for the Bridge (not CI). Used by scripts/linux-check.sh.
# Built from stdin without a build context, so nothing from the repository is copied in.
# The source is mounted read-only at /src; CARGO_HOME and CARGO_TARGET_DIR live in named volumes.
# Same Rust release as the Windows host (rustc 1.100.1, 2026-12-04).
FROM rust:1.100.1-slim-bookworm

# gcc and libc6-dev come with the slim image. bash runs the PTY tests; zsh is for S11.
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash zsh procps \
 && rm -rf /var/lib/apt/lists/* \
 && rustup component add clippy rustfmt

# Tests run as an ordinary user, as the Bridge would (root skips permission checks). The volume
# mount points are created here with this owner, so new named volumes start out owned by it.
RUN useradd --create-home --uid 1000 --shell /bin/bash agt \
 && mkdir -p /cargo-home /target /work/tmp /work/agettalk-tests \
 && chown agt:agt /cargo-home /target /work/tmp /work/agettalk-tests \
 && chmod 0700 /work/tmp /work/agettalk-tests

ENV CARGO_HOME=/cargo-home \
    CARGO_TARGET_DIR=/target \
    CARGO_BUILD_JOBS=2 \
    CARGO_PROFILE_DEV_DEBUG=0 \
    CARGO_PROFILE_TEST_DEBUG=0 \
    CARGO_INCREMENTAL=0 \
    CARGO_TERM_COLOR=never \
    TMPDIR=/work/tmp \
    AGETTALK_TEST_ROOT=/work/agettalk-tests

USER agt
WORKDIR /src
