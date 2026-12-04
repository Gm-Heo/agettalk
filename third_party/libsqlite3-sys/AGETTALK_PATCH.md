# AGETTALK patch of libsqlite3-sys 0.40.0

Source: the crates.io package `libsqlite3-sys 0.40.0` (MIT, see `LICENSE`).

Why: upstream's `bundled-sqlcipher` feature requires OpenSSL on Windows. `sqlcipher-src` already
ships SQLCipher's own libtomcrypt provider, which needs only a C compiler. Details: ADR-0004.

Changes:

1. `build.rs`: build SQLCipher with `SQLCIPHER_CRYPTO_LIBTOMCRYPT` and compile
   `sqlcipher_src::LIBTOMCRYPT_SOURCES` into a static library on every OS, so no OpenSSL or
   CommonCrypto is needed. When the target is Windows, also link `advapi32` (`CryptGenRandom`);
   on Unix libtomcrypt reads `/dev/urandom`. Upstream's OpenSSL/CommonCrypto path is kept only for
   the `bundled-sqlcipher-vendored-openssl` feature on non-Windows hosts, which AGETTALK does not
   enable. With host and target both Windows the build is exactly as before (2026-12-04 change
   only widened the condition).
2. `build.rs`: when the target is Unix (`CARGO_CFG_UNIX`), add
   `-DSQLITE_DEFAULT_FILE_PERMISSIONS=0600`, so the database and its journals are created as
   0600 rather than 0644 & ~umask. Windows does not get this flag.
3. Removed files that this build does not use: everything in `sqlite3/` except
   `wasm32-wasi-vfs.c` (`build.rs` watches that file), and cargo's own metadata files.

Known weakness of the libtomcrypt provider (not patched; recorded in docs/security/THREAT_MODEL.md
section 4): SQLCipher seeds libtomcrypt's Fortuna once per process from `rng_get_bytes`
(`libtomcrypt/prngs/rng_get_bytes.c`), and draws the database salt, every page IV and its
internal masks from it. `rng_get_bytes` tries `/dev/urandom`, then `/dev/random` (Windows:
`CryptGenRandom`), and when that source cannot be opened or read (no `/dev` in a chroot or
sandbox, descriptor limit reached, `CryptAcquireContext` failure) it silently falls back to
`_rng_ansic`, bits from `clock()` timing jitter, which is weak and partly predictable. SQLCipher
does not tell the two apart. The fallback is not reachable while the system source works; there
is no build switch to turn it off without changing C source.

No C source was changed. SQLCipher, SQLite and libtomcrypt come from the crates.io package
`sqlcipher-src` (exact version in this crate's `Cargo.toml`, checksum in the workspace
`Cargo.lock`).

When updating:

- Start again from the new published crate and reapply changes 1 and 2 (search `build.rs` for `AGETTALK`).
- **`cargo audit` does not report crates.io advisories for this path crate.** Check RustSec for
  `libsqlite3-sys`, and the SQLite, SQLCipher and libtomcrypt release notes, by hand.
