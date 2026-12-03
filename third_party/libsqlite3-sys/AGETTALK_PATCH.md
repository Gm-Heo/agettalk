# AGETTALK patch of libsqlite3-sys 0.40.0

Source: the crates.io package `libsqlite3-sys 0.40.0` (MIT, see `LICENSE`).

Why: upstream's `bundled-sqlcipher` feature requires OpenSSL on Windows. `sqlcipher-src` already
ships SQLCipher's own libtomcrypt provider, which needs only a C compiler. Details: ADR-0004.

Changes:

1. `build.rs`: when host and target are both Windows, build SQLCipher with
   `SQLCIPHER_CRYPTO_LIBTOMCRYPT`, compile `sqlcipher_src::LIBTOMCRYPT_SOURCES` into a static
   library and link `advapi32` (`CryptGenRandom`). Other platforms keep upstream's behavior and
   were not built or tested.
2. Removed files that this build does not use: everything in `sqlite3/` except
   `wasm32-wasi-vfs.c` (`build.rs` watches that file), and cargo's own metadata files.

No C source was changed. SQLCipher, SQLite and libtomcrypt come from the crates.io package
`sqlcipher-src` (exact version in this crate's `Cargo.toml`, checksum in the workspace
`Cargo.lock`).

When updating:

- Start again from the new published crate and reapply change 1.
- **`cargo audit` does not report crates.io advisories for this path crate.** Check RustSec for
  `libsqlite3-sys`, and the SQLite, SQLCipher and libtomcrypt release notes, by hand.
