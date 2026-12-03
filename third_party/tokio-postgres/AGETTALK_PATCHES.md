# AGETTALK patches of tokio-postgres 0.7.18 and postgres-protocol 0.6.12

Source: the crates.io packages `tokio-postgres 0.7.18` and `postgres-protocol 0.6.12` (both
MIT OR Apache-2.0, see `LICENSE-MIT` and `LICENSE-APACHE` in each folder), copied from the local
cargo registry source cache into `third_party/tokio-postgres` and `third_party/postgres-protocol`.
Used through `[patch.crates-io]` in the workspace `Cargo.toml`. `postgres-types` is **not**
vendored (0.2.14 from crates.io, unchanged). tokio-postgres is built with
`default-features = false` (no `runtime`: the driver cannot resolve or dial anything itself).

Why: owner decision of 2026-12-02 (`docs/design/ssh-db-rooms-and-mobile.md`, "DB 종류와 MySQL
라이브러리": PostgreSQL uses tokio-postgres, patched like mysql_async if needed). Upstream:

- keeps the password as a plain `Vec<u8>` in `Config` (never zeroized; `Client` does not keep it);
- answers `AuthenticationCleartextPassword` (sends the password) and `AuthenticationMD5Password`
  (sends an MD5 hash) automatically, and accepts `trust` (no authentication) silently;
- keeps the SCRAM-normalized password and the salted password (password-equivalent) in plain
  buffers, and leaves ClientKey/StoredKey/ServerKey on the stack;
- logs the SQL text of every prepared statement and the parameter values of every execution at
  `debug`, and every server notice (free text, may contain data) at `info`.

`AGETTALK_PATCHES.diff` in each folder is the complete diff against the published crate
(`diff -ruN`, `a/` = published, `b/` = the folder). Every changed place carries an
`AGETTALK patch (Pn)` comment.

## Changes

**P1. Password lifetime** (tokio-postgres `Cargo.toml`, `src/config.rs`, `src/connect_raw.rs`)

- `Config.password` is `Option<Zeroizing<Vec<u8>>>` (zeroized on drop and on replacement; `Debug`
  was already redacted upstream). `zeroize = "1.9"` added.
- New `Config::connect_raw_once(&mut self, stream, tls)`: **takes** the password out of the
  configuration before anything is sent; afterwards `Config::get_password()` is `None`, whatever
  the outcome. The attempt owns the password in a `Zeroizing` buffer and drops it right after
  authentication (success or failure), before the session parameters are read; every earlier
  error path drops it too.
- The original `Config::connect_raw` / `connect_raw` keep upstream semantics (they authenticate
  with a `Zeroizing` copy and leave the config untouched). AGETTALK uses only `connect_raw_once`.

**P2. SCRAM-SHA-256 only** (tokio-postgres `src/connect_raw.rs`, `src/error/mod.rs`)

- The first authentication message must be `AuthenticationSASL` offering `SCRAM-SHA-256` (or
  `-PLUS`). `AuthenticationOk` without an exchange (`trust`), `AuthenticationCleartextPassword`,
  `AuthenticationMD5Password`, Kerberos, SCM, GSS, SSPI and SASL without SCRAM return a new
  error kind before the client **answers** the request: `Error::is_auth_method_refused()`.
  What has already been sent at that point is the startup message (user, database, `options`,
  `application_name`), over the verified TLS session, never the password: the protocol sends
  it before the server names its authentication method. An undefined request code fails to
  parse (an I/O error), also without an answer. `AuthenticationOk` in the middle of the SCRAM
  exchange is an unexpected message (no session).
- The cleartext/MD5 answering code (`authenticate_password`) is removed.
- `Error::is_tls()` added so the adapter can tell `sslmode=require` refusals and certificate
  failures from other errors without parsing text.
- Consequence: a server configured with `trust`, `password` or `md5` for the account cannot be
  used. The account needs `scram-sha-256` in `pg_hba.conf` (PostgreSQL 14+ default).

**P3. No SQL, parameters or notices in logs** (tokio-postgres `src/prepare.rs`, `src/query.rs`,
`src/connection.rs`, `src/simple_query.rs`)

- `prepare` logs the statement name (and parameter types) only, not the SQL text.
- `query`/`execute` no longer log parameter values (the `BorrowToSqlParamsDebug` helper is gone).
- `simple_query` and `batch_execute` no longer log the query text (upstream: `debug!`). AGETTALK
  never calls them (extended protocol only), but the API stays.
- Notices are discarded (`trace!("notice discarded")`) instead of `info!(severity, message)`.
- Checked (2026-12-03): the remaining `log` calls in tokio-postgres are `trace!` state messages
  in `connection.rs` and `debug!` of statement **names** in `prepare.rs`, `copy_in.rs` and
  `copy_out.rs`; postgres-protocol has none. No SQL, parameter or row value is logged.
- `Error`'s `Display` still includes the server message for `DbError`s: AGETTALK never logs
  driver errors, it keeps the SQLSTATE only.

**P4. SCRAM secrets zeroized** (postgres-protocol `Cargo.toml`, `src/authentication/sasl.rs`,
`src/password/mod.rs`)

- `hmac` built with its `zeroize` feature (HMAC states wipe on drop); `zeroize = "1.9"` added.
- `normalize` returns `Zeroizing<Vec<u8>>`; `State::Update.password` and
  `State::Finish.salted_password` are `Zeroizing`; `hi()` (PBKDF2) zeroizes its running block and
  returns `Zeroizing<[u8; 32]>`; ClientKey, StoredKey, ClientSignature, ClientProof and ServerKey
  are zeroized after use; `ScramSha256` zeroizes its last message (it holds the proof) on drop.
- `password::scram_sha_256` (server-side hash helper, unused by AGETTALK) only adapts to the new
  `hi()` return type.

Not covered (recorded in THREAT_MODEL T39): `stringprep` temporaries for passwords that are not
plain printable ASCII (ASCII passwords take its borrowed fast path), compiler stack temporaries,
the framed write buffer that held the SASL messages (it contains the one-time proof, not the
password or a password-equivalent), rustls internal buffers, allocator copies, swap and crash
dumps.

**P5. Size limits** (postgres-protocol `src/message/backend.rs`; tokio-postgres `src/codec.rs`,
`src/connect_raw.rs`, `src/connection.rs`, `src/error/mod.rs`)

- Upstream framed any length up to 2 GiB and buffered the whole message before parsing it.
  `backend::max_message_len(tag)`: 16 MiB (`MAX_MESSAGE_LEN`) for rows and everything else,
  64 KiB for `ErrorResponse`, `NoticeResponse`, `NotificationResponse` and authentication
  requests (so every field of an error or notice is bounded too), 8 KiB per `ParameterStatus`.
  `Header::parse` (used by the codec) and `Message::parse` return an `InvalidData` I/O error
  carrying `backend::MessageTooLarge` as soon as the 5-byte header announces more; nothing of
  the body is buffered. The connection ends. `Error::is_message_too_large()` finds it.
- Startup (`read_info`): at most 128 `ParameterStatus` messages and 32 notices kept for later;
  more is an unexpected-message error. After startup the connection keeps at most 128
  distinct parameters (a new name beyond that ends the connection).
- Consequence: a single row (or `COPY` chunk) above 16 MiB, or an error/notice text above
  64 KiB, ends the session.

**P6. SCRAM hardening** (postgres-protocol `src/authentication/sasl.rs`; tokio-postgres
`src/connect_raw.rs`, `src/tls.rs`, `src/error/mod.rs`)

- Iteration count: at least `MIN_ITERATION_COUNT` = 4096 (RFC 7677, PostgreSQL default), at
  most 100000 (upstream cap, kept). Checked before PBKDF2 runs.
- The server nonce must start with the client nonce **and be longer** (upstream accepted an
  echo of the client nonce).
- `sasl::tls_server_end_point_hash(cert_der)`: RFC 5929 `tls-server-end-point` data (the
  certificate hashed with its signature hash; SHA-256 for MD5/SHA-1; `None` for RSASSA-PSS,
  EdDSA or unknown algorithms). `tls::ChannelBinding::from_server_certificate` wraps it for
  `TlsStream` implementations (bridge-remote passes the verified rustls leaf certificate).
- When the server offers `SCRAM-SHA-256-PLUS` and channel binding is not `Disable`, it is used;
  if the stream has no binding data, the connection is refused (upstream silently fell back to
  `n,,`). `channel_binding=require` against a server without `-PLUS` keeps refusing. Both are
  the new `Error::is_channel_binding_refused()`, returned before the SASL initial response.
- `Error::is_authentication()` (client-side SCRAM failure: parameters refused, bad server
  signature) so the adapter can map it without parsing text.

**P7. `runtime` feature guard** (tokio-postgres `src/lib.rs`)

- `AGETTALK_RUNTIME_FEATURE` (`#[doc(hidden)]`) = `cfg!(feature = "runtime")`. The manifest
  still says `default = ["runtime"]`; the workspace uses `default-features = false`, and
  `bridge-remote` asserts the constant is `false` at compile time (`db::pg`), so feature
  unification cannot turn `runtime` back on without failing the build.

## Updating

1. Copy the new published sources over both folders (keep this file).
2. Re-apply P1–P7 by hand using the two `AGETTALK_PATCHES.diff` files and the `AGETTALK patch`
   comments; re-check every place that reads `config.password` and every `Message::Authentication*`
   match arm, every place that frames or parses backend messages (P5), the SASL mechanism
   choice (P6), and grep for new `debug!`/`info!` calls that print SQL, parameters or notices.
3. Regenerate the diffs, run `cargo test -p bridge-remote` (the `db::pg` tests cover P1–P3 and
   P5–P7; zeroization itself (P1, P4) is not observable from a test and is not tested),
   `cargo audit` (it does not check path crates: read the upstream changelog and RUSTSEC for
   `tokio-postgres` and `postgres-protocol` yourself), and get a review.
