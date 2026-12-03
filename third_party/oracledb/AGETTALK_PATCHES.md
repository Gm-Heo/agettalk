# AGETTALK patches of oracledb 26.0.0-beta.6

Source: the crates.io package `oracledb 26.0.0-beta.6` (Oracle's pure-Rust thin driver,
`UPL-1.0 OR Apache-2.0`, see `LICENSE.txt` and `NOTICE.txt`), copied from the local cargo
registry source cache on 2026-12-03. Package checksum (SHA-256 of
`oracledb-26.0.0-beta.6.crate`, equal to the crates.io index `cksum`):
`03813952b1aeba41b54330ea0fb993c0807c785720ff0b9c3e2c8385c1eda9fe`. Upstream commit
(`.cargo_vcs_info.json`): `f1a0d1890d13128c73ba26034d9da70677f3df6c`. Used through
`[patch.crates-io]` in the workspace `Cargo.toml`, pinned `=26.0.0-beta.6`.

Why: owner decisions of 2026-12-02 ("라이브러리를 고쳐쓰기로") and 2026-12-03 (Oracle download
approved, option A of `docs/design/ssh-db-rooms-and-mobile.md`, "Oracle 드라이버 검토"). Upstream
dials and resolves on its own and follows listener redirects (no SSH tunnel possible), trusts
every public CA (webpki-roots) plus wallet files, allows TLS 1.2 and plaintext `tcp`, keeps the
password for the life of the connection and copies it unwiped, accepts the 11G SHA-1 verifier,
dumps every packet (TLS plaintext included) to stdout when `RSO_DEBUG_PACKETS` is set, reads
`TNS_ADMIN`/`ORACLE_HOME`/`ORA_SDTZ`, sends this PC's host and OS user names, builds aws-lc-sys
(C, cmake) through rustls's default provider, and panics on several malformed server answers.

`AGETTALK_PATCHES.diff` is the diff against the published crate (`diff -ruN`, `a/` =
published, `b/` = this folder), except the removed folders and files listed under "Manifest"
(`tests`, `examples`, `src/bin`, `Cargo.lock`, `.github`, `.gitignore`, `.gitattributes`), which
are left out to keep it readable. Every changed place carries an `AGETTALK patch (On)` or
`AGETTALK addition` comment.

## Changes

**Manifest** (`Cargo.toml`): rustls with `default-features = false, features = ["ring", "std"]`
(no aws-lc-rs/aws-lc-sys/cmake, no `tls12` feature: TLS 1.3 only across the workspace).
`webpki-roots`, `pkcs8` (wallets), `whoami` and `sha1` (11G) removed, `zeroize` added. The
upstream binaries (`src/bin`), examples and integration tests (all need a live database and the
driver-dialled `connect()`, which this build refuses), `Cargo.lock`, `.github`, `.gitignore` and
`.gitattributes` are removed, as are cargo's `.cargo-ok`/`.cargo_vcs_info.json`.
`src/config/tnsnames_file_parser.rs` is removed. The `arrow` feature is kept but empty: its
optional dependencies (`arrow-array`, `arrow-schema`; not in the lock or the local cache) are
removed, so enabling it does not compile.
`lib.rs` allows `dead_code`: the cut-off upstream paths keep their helpers (smaller rebases).

**O1. Caller-supplied stream** (`src/transport.rs`, `src/client/mod.rs`,
`src/connection/{mod,conn_impl}.rs`, `src/config/{connect_options,connect_string_parser,mod,defaults}.rs`)

- New public API: `Connection::connect_on_stream(config, &StreamTarget, Box<dyn DbStream>,
  TlsSetup)`. `DbStream` is any blocking `Read + Write + Send` with a call timeout and
  `shutdown` (implemented for `TcpStream`; AGETTALK passes an SSH tunnel channel or a socket it
  dialled itself). `StreamTarget` = host, port, service name, protocol, SDU; it becomes the one
  address and `SERVICE_NAME` of a descriptor built directly (`Description::for_stream`), never
  parsed from a connect string. Host and service name must be letters, digits and a few
  punctuation characters (no `(`, `)`, `=`), so they cannot change the descriptor.
- `Client::connect` (used by `oracledb::connect`, `Connection::connect` and `Pool`) returns
  `ErrorKind::AgettalkDriverDialRefused`: the driver never resolves names or opens sockets.
  `AddressOption::connect` is cut off the same way.
- Every listener `REDIRECT` packet is refused (`ErrorKind::AgettalkRedirectRefused`) as soon
  as it is read (`messages/connect.rs`), also one announcing 0 bytes of address data (upstream
  sent the connect packet again for it, without end); nothing is dialled. The connect loop
  sends at most 8 connect packets (`MAX_CONNECT_ROUNDS`; a TLS renegotiation needs one
  RESEND), then fails.
- No `tnsnames.ora`: an alias is never looked up (`NoConfigDir`), and `TNS_ADMIN`/`ORACLE_HOME`
  are not read. The session time zone is `+00:00` (upstream read `ORA_SDTZ`, else the PC's
  offset). Program, machine and OS user default to `agettalk` (upstream: `current_exe`,
  `whoami` host and user names). Their setters (`Config::set_program`/`set_machine`/
  `set_osuser`, unused by AGETTALK) accept letters, digits, `.`, `_`, `-` only, 1 to 64 bytes
  (upstream's network name rule also let quotes, `\`, `;`, `,` through into the descriptor's
  `CID`). `AUTH_PID` is the fixed value `1` (upstream: this process's id).

**O2. TLS** (`src/transport.rs`, `src/client/mod.rs`)

- Only `tcps`: any other protocol returns `ErrorKind::AgettalkTlsRequired` **before the stream
  is used** (upstream authenticated in plaintext over `tcp`).
- The TLS configuration is the caller's (`TlsSetup::new(Arc<rustls::ClientConfig>,
  ServerName)`), also for a TLS renegotiation the server asks for. No webpki-roots, no wallet
  (`ewallet.pem`), no client certificate, no global or aws-lc default provider. After the
  listener has accepted and before authentication starts, the driver checks that the finished
  handshake is TLS 1.3 (`Transport::check_tls13`), else `AgettalkTlsRequired`.

**O3. Password** (`src/secret_value.rs`, `src/config/base.rs`, `src/client/mod.rs`,
`src/messages/{auth,fast_auth,mod}.rs`, `src/connection/conn_impl.rs`)

- `SecretValue` holds a `Zeroizing<Vec<u8>>` (upstream: XOR-obfuscated copy, plain `Vec` copies
  never wiped); `Debug` prints `SecretValue(<redacted>)`.
- `Client::new` takes the password (and any new password) out of the `Config` it keeps;
  `connect_on_stream` drops them as soon as authentication ends, success or failure, and zeroes
  the packet write buffer (`Transport::wipe_write_buffer`). `Connection::agettalk_holds_password`
  (doc-hidden) lets tests check it.
- 12C verifier only: in the phase one answer, an `AUTH_VFR_DATA` with any other type (11G
  `0xb152`/`0x1b25`, 10G, ...) returns `ErrorKind::AgettalkVerifierRefused` before the password
  is used; the SHA-1 branch is removed and `generate_verifier` refuses non-12C again.
- PBKDF2 key, password hash, session key halves, combo key, temporary key text, speedy key and
  the padded password are `Zeroizing`; the auth key/value pairs wipe their values on drop. The
  combo key is not kept after authentication, so `change_password` returns
  `AgettalkPasswordNotRetained` before sending anything.
- Server values the verifier needs are checked instead of `unwrap`ped: missing or non-hex values,
  session keys other than 32/48 bytes and PBKDF2 iteration counts outside
  `1..=MAX_VGEN_ITERATIONS` (100,000, `AUTH_PBKDF2_VGEN_COUNT`, Oracle's default 4,096) or
  `1..=MAX_SDER_ITERATIONS` (10,000, `AUTH_PBKDF2_SDER_COUNT`, default 3) are errors; nothing
  is sent then (`Message::take_pre_process_error`, checked by `perform_round_trip`). Session
  numbers that do not parse default to 0.
- The server's `AUTH_SVR_RESPONSE` (its proof that it knows the verifier) is not checked, as
  upstream: the server is authenticated by TLS (the caller's anchor and name check).
- Not covered: rustls internal buffers, the `WriteBuffer` holding the encrypted auth message,
  stack temporaries inside the hash and cipher crates, allocator copies.

**O4. Logging** (`src/transport.rs`): the `RSO_DEBUG_PACKETS` dump (`print_packet`, socket
number, op headers, `println!`) is removed completely. The crate has no other packet, SQL or
value logging (no `log`/`tracing` dependency, no `print!`/`eprintln!`/`dbg!`).

**O5. Cancel** (`src/transport.rs`, `src/error.rs`): no new driver thread. The caller's stream
fails a read with `TimedOut` at the call deadline or on cancel; the existing path then sends an
INTERRUPT marker and resets the connection (`Error::is_call_timeout()` added). The sticky
semantics and deadlines live in `bridge-remote` (`db/oracle/bridge.rs`). `Transport` records
the size of the last packet only when it returns a whole packet (upstream recorded it as soon
as the header was read, so a read cut mid-packet made the reset exchange shift the buffer by a
packet it never returned: garbage, or an out-of-bounds panic).

**O6. Sizes and malformed answers** (`src/transport.rs`, `src/client/mod.rs`, `src/packet.rs`,
`src/messages/{connect,execute,data_types}.rs`, `src/statement/public.rs`, `src/connection/conn_impl.rs`, `src/agettalk.rs`, `src/row.rs`, `src/lob.rs`,
`src/read_buffer.rs`, `src/ora_type/*.rs`, `src/json.rs`, `src/vector.rs`,
`src/dbobject/object.rs`, `src/response/error_info.rs`)

- A packet larger than the SDU buffer is refused at once (`AgettalkPacketTooLarge`; upstream
  waited for it forever), a packet shorter than its header is an error (upstream sliced it and
  panicked), a short marker packet is not a reset (upstream indexed past its end).
- One response may bring at most `MAX_RESPONSE_BYTES` = 16 MiB over all its packets.
- `todo!()` on native network encryption and on unknown connect answers, and the `unwrap` on a
  listener refusal number, are errors now.
- Server values are decoded fallibly (`read_buffer::FromBuf::from_buf` returns `Result`;
  callers in `db_value.rs` (via `read_value`), `json.rs`, `vector.rs`, `dbobject/object.rs`,
  `messages/data_types.rs`): dates and timestamps shorter than 7 bytes or with an hour,
  minute or second byte of 0, intervals shorter than 11/5 bytes, floats and doubles of the
  wrong length, an empty boolean, integers longer than their type, an object
  `BINARY_INTEGER` that is not 4 bytes, and `NUMBER`s that are empty, have more than 20
  mantissa bytes, a mantissa byte outside the encoding or more than 40 digits are errors
  (upstream indexed, sliced, underflowed, or printed a digit above 9 and panicked).
- LOB locators shorter than their flag offsets: `Client::add_lob_to_close` drops them (not a
  temporary LOB) and `Lob::string_encoding` reads the flags as 0 (upstream indexed past the
  end). `Lob::drop` uses `try_lock` and never blocks or panics: the thread may already hold the
  client (a row dropped inside a client call, or while a panic unwinds, where a second panic
  aborts the process); a locator it cannot queue is freed by the server at session end.
- `Statement::drop` (`src/statement/public.rs`) no longer unwraps the client lock: after a
  panic inside a client call the mutex is poisoned, and the statement dropped during that
  unwinding panicked again and aborted the process (found with a deliberately broken
  transport). While unwinding it only tries the lock; a poisoned or busy client is left alone.
  `ConnImpl::drop` (`src/connection/conn_impl.rs`) does not log off while a panic unwinds (no
  network I/O or answer parsing then; the stream closes with the client).
- The `todo!()`s on batch errors (`response/error_info.rs`) and array DML row counts
  (`messages/execute.rs`) are errors; a statement that must be parsed but has empty SQL is
  refused before sending (`ExecuteMessage::take_pre_process_error`, upstream `todo!()`).
- `Row::agettalk_cell(i)` returns a `CellView` (borrowed text/bytes, `NUMBER` as decimal text,
  LOB type and locator size only) so the caller maps cell by cell against its own budget;
  `Lob::known_size` gives the size without a round trip.

**Errors** (`src/error.rs`): new `ErrorKind`s `AgettalkTlsRequired`, `AgettalkPacketTooLarge`,
`AgettalkVerifierRefused`, `AgettalkRedirectRefused`, `AgettalkPasswordNotRetained`,
`AgettalkDriverDialRefused`.

**Elsewhere** (`src/end_user_security_context.rs`): follows the `Zeroizing` `SecretValue`.

## Not patched (known)

- `Response::add_packets` re-copies all packets of a response each time more data is needed
  (quadratic in the packet count for servers without end-of-response). Bounded by the 16 MiB
  response cap and the 25-row fetch size used by `bridge-remote`.
- Object type columns trigger dictionary queries inside the driver (type discovery). Shown as
  `object` by `bridge-remote`.
- `test_config.rs` (`get_test_config`) still reads test environment variables; never called.
- Untrusted-server parsing beyond the paths above (TTC describe info, row data, error info,
  JSON/OSON, vectors, objects) is upstream code and not fuzzed; malformed answers that still
  panic are caught by `spawn_blocking` in `bridge-remote` (the session is closed). This needs
  unwinding: `bridge-remote` refuses to compile with `panic = "abort"`. Running the driver in a
  child process (contains an abort, a hang or memory blow-up as well) is a possible later step.

## Tests

`cargo test -p oracledb --lib` runs `src/agettalk_tests.rs` (a statement dropped while unwinding
with a poisoned client; malformed values: `NUMBER`s,
dates, intervals, floats, short LOB locators, `Lob::drop` with the client held). No Oracle
server: the rest of the patches are exercised from `crates/bridge-remote/src/db/oracle/tests.rs`
against a fake TNS listener (TLS 1.3 via rustls, connect/accept, protocol, data types, both
authentication phases with a 12C or 11G verifier and chosen PBKDF2 counts, redirect modes
(with and without address data), a TLS 1.2-only mode, `STATUS` answers, interrupt/reset
markers, a packet split around an interrupt, a packet that drips one byte at a time, a packet
header above the SDU). Never verified against a real server: TLS against an Oracle listener,
real 12C authentication (the fake does not check the proof), query results, LOB locators,
renegotiation, break/reset timing. Not tested: a response above 16 MiB (with the quadratic
re-copy above, a fake answer of that size takes too long in a debug build).

## When updating

1. Copy the new published crate into a scratch folder on D and apply `AGETTALK_PATCHES.diff`
   (`patch -p1`); resolve conflicts with the `AGETTALK patch` comments and this list. Look for
   new socket, DNS, file, environment and `print!` uses, new `get_value()` callers, new
   verifier types and new `todo!`/`unwrap` on server data.
2. Regenerate `AGETTALK_PATCHES.diff`, update this file and the `=` pin in the workspace.
3. Run `cargo test -p oracledb --lib` and `cargo test -p bridge-remote db::oracle`, and check
   that `aws-lc-sys` and `cmake` are not
   in `Cargo.lock`.
4. **`cargo audit` does not report crates.io advisories for this path crate.** Check RustSec and
   the upstream `SECURITY.md` for `oracledb` by hand.
