# AGETTALK patches of mysql_async 0.37.1

Source: the crates.io package `mysql_async 0.37.1` (MIT OR Apache-2.0, see `LICENSE-MIT` and
`LICENSE-APACHE`), copied from the local cargo registry source cache. Used through
`[patch.crates-io]` in the workspace `Cargo.toml`. `mysql_common` is **not** vendored (0.37.3
from crates.io, unchanged).

Why: owner decision of 2026-12-02 (`docs/design/ssh-db-rooms-and-mobile.md`, "DB 종류와 MySQL
라이브러리"). Upstream keeps the password in `Opts` for the life of every connection (for
`reset`/`change_user`), prints it in `Debug`, and can only dial TCP or a Unix socket itself, so
the SSH tunnel needed a loopback forwarder.

`AGETTALK_PATCHES.diff` is the complete diff against the published crate (`diff -ruN`, `a/` =
published, `b/` = this folder). Every changed place in the source carries an
`AGETTALK patch (Pn)` comment.

## Changes

**P1. Caller-supplied stream** (`src/io/mod.rs`, `src/io/tls/rustls_io.rs`,
`src/conn/mod.rs`; rustls builds only)

- `Endpoint::Custom(Option<CustomStream>)` and `Endpoint::CustomSecure(TlsStream<CustomStream>)`.
  `CustomStream` boxes any `AsyncRead + AsyncWrite + Send + Unpin + 'static`; it sits in a
  never-locked `std::sync::Mutex` (`get_mut` only) so `Conn` stays `Sync`.
- `Endpoint::make_secure` upgrades `Custom` with the **same** `TlsConnector` (root store,
  `DangerousVerifier` wrapper, `ServerName` from `tls_hostname_override` or `ip_or_hostname`)
  as a TCP stream. `is_secure()` is true for `CustomSecure` (so `caching_sha2_password` full
  auth sends the password over TLS, as on TCP). No liveness probe and no `TCP_NODELAY` for a
  custom stream.
- `Conn::new_on_stream(opts, stream)`: the connection phase of `Conn::new` (now shared in
  `Conn::connect_on`) over the given stream. No socket reconnect.
- Why: run TLS directly over the SSH `direct-tcpip` channel; the one-shot loopback forwarder
  and its local port race are gone.

**P2. Password lifetime** (`src/opts/mod.rs`, `src/conn/mod.rs`,
`src/conn/routines/change_user.rs`, `src/error/mod.rs`)

- `MysqlOpts.pass` and `ChangeUserOpts.pass` are `SecretPass(Zeroizing<String>)`.
- `Opts::take_pass`: `Conn::connect_on` takes the password out of `Opts` **before** connecting
  (moved if the caller passed the only reference, otherwise copied into another `Zeroizing`).
  The connection keeps password-free `Opts`; the password lives in `ConnInner.auth_pass` only
  until `continue_auth` returns, then it is dropped (zeroized). Error paths drop it too.
  `Conn::opts().pass()` is `None` afterwards.
- Socket reconnect (`prefer_socket`, Unix only) is a second authentication: the password is
  passed to it explicitly and dropped right after. Never used by AGETTALK (`prefer_socket(false)`).
- `Conn::change_user` requires a fresh password (`ChangeUserOpts::with_pass`); without one it
  returns `DriverError::PasswordNotRetained` before sending anything. The given password is
  used for that authentication only and is never stored in `Opts`. Since the old password is
  unknown, a pooled connection always leaves its pool on `change_user` (upstream compared
  options). Consequence: `Pool` connections on servers without `COM_RESET_CONNECTION`
  (MySQL < 5.7.3, MariaDB < 10.2.4) are dropped instead of reset. `Pool` itself keeps its
  `Opts` (with the `Zeroizing` password) to open new connections; AGETTALK does not use `Pool`.
- `Opts::from_url` removes the password from the URL kept as the address (P4).

**P3. Authentication scratch buffers** (`src/buffer_pool.rs`, `src/io/mod.rs`,
`src/conn/mod.rs`, `src/conn/routines/change_user.rs`)

- `BufferPool::get_secret(cap)` / `get_secret_with`: a fresh pre-sized buffer that never
  returns to the pool and is zeroized (contents and spare capacity) on drop. Used for the
  handshake response, the auth-switch response, the `caching_sha2_password` cleartext password
  and `COM_CHANGE_USER`.
- The scramble / cleartext `AuthPluginData` is zeroized once serialized (`wipe_auth_data`).
- After authentication (connect and `change_user`) the framed write buffer is zeroed over its
  whole allocation (`Stream::wipe_write_buffer`, reclaims advanced bytes first, never
  reallocates).
- Not covered: rustls internal buffers (plaintext is encrypted in place), stack temporaries in
  mysql_common's scramble functions, copies made by moves, allocator copies, the RSA path for
  `caching_sha2_password` without TLS (AGETTALK always uses TLS).

**P4. Debug redaction** (`src/opts/mod.rs`, `src/buffer_pool.rs`)

- `SecretPass` prints `<redacted>`, so `Debug` of `Opts`, `OptsBuilder`, `MysqlOpts` and `Conn`
  never shows the password (`ChangeUserOpts` already redacted it). A URL address no longer
  carries the password. Secret `PooledBuf`s print `PooledBuf(<redacted>)`.
- Not covered: `ClientIdentity` key material in `SslOpts` (AGETTALK uses no client certificate).

**P5. Unsupported auth plugins** (`src/conn/mod.rs`, `src/error/mod.rs`)

- On an auth switch to `client_ed25519` or `parsec` (built without the `client_ed25519` /
  `client_parsec` features) or to an unknown plugin (`sha256_password`, ...), return
  `DriverError::AuthPluginUnsupported` **before sending anything**. Upstream panics in
  mysql_common's `gen_data` for ed25519/parsec without the features, and sent an empty packet
  for unknown plugins. `mysql_clear_password` and `mysql_old_password` stay refused by the
  existing `enable_cleartext_plugin(false)` / `secure_auth` checks.

**P3 additions** (`src/io/mod.rs`, `src/conn/mod.rs`, `src/lib.rs`)

- `impl Drop for Stream` zeroes the framed write buffer, including bytes still queued. So the
  buffer is wiped on every path of `connect_on`: success (explicit wipe right after
  authentication), `continue_auth` and other errors, and a dropped future. (`Stream::close`
  now `take()`s the codec because of the `Drop`.)
- `Conn::change_user` holds the fresh password in an `AuthScratchGuard` whose `Drop` clears
  `auth_pass` and wipes the write buffer, so a dropped `change_user` future leaves neither.
  Bytes still queued in an interrupted `change_user` are wiped when the stream is dropped.
- Test hook: `mysql_async::agettalk_final_wipes()` (`#[doc(hidden)]`, thread-local counter of
  streams wiped by `Stream::drop`), used by `failed_or_abandoned_connect_wipes_the_write_buffer`
  (wrong password, and a connect future dropped on a timeout). The `change_user` guard has no
  test of its own (`auth_pass` is private and the fake answers too fast to drop the future
  mid-flight).

**P6. TLS required** (`src/conn/mod.rs`, `src/error/mod.rs`)

- `Conn::new`, `Conn::new_on_stream` and `connect_on` return `DriverError::TlsRequired` when
  `ssl_opts` is `None`, before dialling or sending anything. There is no plaintext mode in
  this build. (`bridge-remote` maps it to `db.tls_required`.)

**P7. Result metadata bound** (`src/queryable/stmt.rs`, `src/conn/mod.rs`,
`src/conn/routines/helpers.rs`, `src/error/mod.rs`)

- A result set header carries the column count as a length-encoded integer (up to 2^64) chosen
  by the server. Upstream cast it to `usize`, preallocated a `Vec` of that length
  (`read_packets`: a huge count aborts the process on allocation failure) and kept every
  column definition packet. `read_column_defs` now refuses more than 65535 columns (the
  prepared-statement protocol's own limit) or more than 16 MiB of definition packets, with the
  new `DriverError::ResultMetadataTooLarge`, and reads the packets one by one (`read_packets`
  removed; it had no other caller).

**Size review (2026-12-03, no patch needed).** mysql_common's packet codec refuses a packet
above `max_allowed_packet` as soon as the chunk header announces it (`PacketTooLarge`, the
connection ends); `bridge-remote` sets 16 MiB (was 64 MiB), so one row is buffered whole up to
16 MiB. Rows are streamed one at a time (`QueryResult::next`); `bridge-remote` maps cells
against the 2 MiB result budget cell by cell and keeps `DECIMAL`/integer text only up to 128
characters (longer is a `str` preview). Error packets are bounded by the packet limit; the
server message is not kept by `bridge-remote`.

**Empty address list caveat** (`src/io/mod.rs`, upstream behaviour, not patched). With
`resolved_ips: Some(vec![])` the driver builds an empty address list and
`TcpStream::connect(&[])` fails: it dials nothing and never falls back to DNS. `None` would
resolve `ip_or_hostname` through DNS. The upstream doc comment of `resolved_ips` says the
opposite of what the code does. `bridge-remote` relies on this (tunnel options carry
`Some(vec![])` so they cannot dial anything; direct options carry the already-checked
addresses). **Re-check this behaviour on every upgrade** (the test
`opts_require_verified_tls_single_statements_and_read_only_setup` pins the options, the tunnel
test pins that the driver opens no socket of its own).

**Error mapping** (`bridge-remote`, not the driver): `UnknownAuthPlugin` from `continue_auth`
(a plugin name this driver does not know) is `DbAuthUnsupported`, like
`AuthPluginUnsupported`, not `Unreachable`.

**Extra** (`src/conn/mod.rs`): `Conn::is_mariadb()` (read-only accessor of the existing flag).

**Manifest** (`Cargo.toml`): `zeroize = "1.9"` added; `bytes` minimum raised from 1.4 to 1.8
(`BytesMut::try_reclaim`). Both were already in the workspace `Cargo.lock`. Removed cargo's
own metadata files (`.cargo-ok`, `.cargo_vcs_info.json`).

**Upstream test touched**: `opts::test::should_convert_url_into_opts` now expects the stored
URL without the password (P4).

## Tests

The crate's own tests need `waker-fn`, which is not in the local registry cache, and most need
a live MySQL server; they were **not** run. The patches are exercised from
`crates/bridge-remote/src/db/tests.rs` against a fake server (TLS 1.3, real
`mysql_native_password` check): in-memory stream connect, password gone from `Conn::opts()`
after auth on direct and tunnel connections, `Debug` of `Opts`/`Conn`/`ChangeUserOpts`/URL
`Opts` without the password, `change_user` refused without a password (nothing sent) and sent
with one, reconnect from the kept `Opts` refused by the server (1045), auth switch to
`client_ed25519`/`parsec`/`sha256_password`/`mysql_clear_password` refused with nothing sent,
MariaDB greeting detection.

## When updating

1. Copy the new published crate into a scratch folder and apply `AGETTALK_PATCHES.diff`
   (`patch -p1`); resolve conflicts by hand using the `AGETTALK patch (Pn)` comments and this
   list. Check for new uses of `opts().pass()` / `opts.pass()` (must read `auth_pass` during
   authentication), new `Endpoint` matches (add `Custom`/`CustomSecure`) and new places that
   serialize authentication data.
2. Regenerate `AGETTALK_PATCHES.diff`, update this file, keep the version pin in the workspace
   `Cargo.toml` equal to the vendored version.
3. Run `cargo test -p bridge-remote` (the DB tests above) and the rustls TLS 1.3-only test.
4. **`cargo audit` does not report crates.io advisories for this path crate.** Check RustSec
   for `mysql_async` and `mysql_common` by hand.
