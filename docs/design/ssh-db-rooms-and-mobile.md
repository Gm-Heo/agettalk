# SSH·DB room and mobile integration design

2026-12-02 · Design proposal (before implementation) · architect review. Only the code was read; no build or test was run. Baseline: `AGETTALK_SSH_DB_NEW_REQUEST.md` v1.1 (hereafter "the request document"), and the owner decisions in §0 below. **Where it differs from the request document, §0 takes precedence.**

## 0. Owner decisions (take precedence over the request document)

| # | Decision | Impact on this design |
|---|---|---|
| D1 | Biometric approval **only for critical commands**. Read-only commands and SQL matching the allowlist run without approval | Replaces the "authenticate every `@c` each time" of request document §1·§4. The difference and residual risk are recorded in THREAT_MODEL (§6) |
| D2 | Android and iOS are one Flutter app. Hardware key·mTLS·pin·command signing are native (Kotlin exists, Swift new) | Swift cannot be built on this PC → **unverified (Mac build required)** |
| D3 | Real-device testing is done by the owner | Only the build output and a short checklist are handed over (§9) |
| D4 | Router port is opened later | Assumes a hostile internet client from the start. External bind stays refused until G4 |
| D5 | Only quick core tests during development, one full run at the end | Each slice lists only a "quick test" (§8) |

## 1. Current structure (based on source as of 2026-12-02)

| Area | Current state | Basis |
|---|---|---|
| WS command handling | `handle_text` re-checks discard·expiry·block on every command → principal match → clientRequestId deduplication → `dispatch` | `crates/bridge-daemon/src/service.rs:441-497` |
| Active commands | Only `sync.request`, `room.list` (always an empty list), `approval.response` (no PTY delivery). `room.create`·`message.send`·`control.*` return `proto.not_implemented` | `service.rs:499-555` |
| Permissions | Device-level strings, 4 of them (`room.read/write/approve/create`). **No per-room ACL** | `crates/bridge-security/src/registry.rs:52-55` |
| Approval engine | CAS that consumes optionId once for PTY. **No device key signature verification** (PROTOCOL §5 not implemented) | `bridge-security/src/approval.rs`, `docs/PROTOCOL.md` §5 |
| PTY | Direct spawn, no shell string. AI-room only; unrelated to SSH/DB | `crates/bridge-pty/src/session.rs:27-37` |
| TLS | rustls ring; both server and client explicitly set `with_protocol_versions(&[TLS13])` | `bridge-security/src/tls.rs:164-181,270`, `Cargo.toml:40` |
| Frame limits | Frame 256 KiB, string 64 KiB, ID 256 B | `crates/bridge-protocol/src/limits.rs:6-14` |
| Mobile | `main.dart` starts with `DemoStore`. Chat, room and approval screens are demo. Real WSS exists only in `HardwareKeyMtlsConnector` (native `ws.*`) | `apps/mobile/lib/main.dart:9`, `lib/security/pinned_tls_connector.dart:80` |
| Android native | Keystore P-256 TLS key, **no** user authentication (for unattended reconnect). Signing bytes chosen by Dart is prohibited | ADR-0005 "key", `security/AndroidDeviceKeys.kt` |
| iOS native | Only `AppDelegate.swift` and `SceneDelegate.swift`. mTLS·key not implemented | `apps/mobile/ios/Runner/` |
| PC management | admin IPC server (S4) proceeding per A30 design. GUI (`apps/desktop`) is an empty folder | `docs/design/admin-ipc-and-gui.md` A30 |
| Cached crates | `D:\Rust\cargo\registry` has **no** russh·ssh-key·mysql family·p256·aes. ring·sha2·zeroize·x509-parser are in the workspace | registry list check |

## 2. Options and recommendation

### 2.1 Rust module placement

| Option | Content | Pros | Cons |
|---|---|---|---|
| A | Everything inside daemon | Few crates | `bridge.rs` (4,874 lines) and `service.rs` overlap with S4 work. Pure-logic tests also go through the daemon build |
| **B (recommended)** | Two new crates: `bridge-rooms` (pure logic, no network), `bridge-remote` (russh·mysql_async isolated). Daemon only connects | Classifier·state machine can be unit-tested quickly. New external dependencies do not spread to other crates. Minimal file conflicts with S4 | workspace members·`Cargo.lock` changes |

### 2.2 Registering the approval signing key

| Option | Content | Judgment |
|---|---|---|
| A | Add approval key SPKI to pairing CSR (new commitment/SAS version) | Requires revising the already-reviewed pairing code and ADR-0006 vectors, and overlaps A30 slice 3 and `pairing.rs`. If a biometric enrollment change invalidates the key, **re-pairing** is required |
| **B (recommended)** | After pairing, `approvalKey.enroll` (mTLS) → Bridge stores as `pending` → **6-digit code compared and approved on the PC** (now the daemon console, admin GUI after S4) | Pairing unchanged, key replacement easy. Blocks someone who has only the TLS key (no user authentication) from swapping in an approval key, via PC approval |

### 2.3 MySQL driver

| Option | Judgment |
|---|---|
| **mysql_async (recommended, download required)** | Uses `Conn` directly (no Pool → no automatic reconnect). Has rustls+ring feature combination. **Conflict:** `Opts` holds the password `String` for the connection's lifetime (not zeroized), no cancel API (KILL QUERY needs a separate connection) |
| sqlx-mysql | Large dependency and same password-holding and cancel problems. No benefit |
| Own MySQL protocol | Password lifetime fully controlled, but authentication plugins·TLS·type scope is large. Excessive for now |

## 3. Bridge (Rust) design

### 3.1 crates·modules

| Location | Module | Responsibility |
|---|---|---|
| `crates/bridge-rooms` (new, no external dependencies) | `room.rs` | Room model `{id, kind: ai/ssh/db, name, envLabel(production/development), target, policy}`. `ai` is reserved only (`proto.not_implemented` on create) |
| | `acl.rs` | Per room×device permissions: `view`, `query` (general lookup), `exec` (@c), `connect`. Default: only the device that created it has all. Other devices are granted on the PC |
| | `lifecycle.rs` | Remote session state·timers (injectable clock) |
| | `command.rs` | Command state machine, execution serialized per room |
| | `challenge.rs` | Approval challenge issuance·signature verification (ring `ECDSA_P256_SHA256_ASN1`)·single consumption |
| | `route.rs` | `@c` detection, general lookup rule parser |
| | `classify_sh.rs`, `classify_sql.rs` | Critical command classifiers (§3.6) |
| `crates/bridge-remote` (new) | `ssh.rs`, `sftp.rs`, `exec.rs`, `tunnel.rs`, `mysql.rs`, `secret.rs` | russh·russh-sftp·mysql_async adapters. Secrets are handled only through the `Zeroizing` wrapper in `secret.rs` |
| `crates/bridge-protocol` | `messages.rs`, `limits.rs` | New message·event types and limits |
| `crates/bridge-storage` | New record kinds | Room profile, room ACL, SSH host key trust, SSH key metadata, DB certificate pin, approval public key. Existing records use AEAD |
| `crates/bridge-daemon` | `rooms/` (new folder), only the `service.rs` dispatch branch | Session ownership, event transmission, auditing, cleanup on revocation·emergency block |

### 3.2 Session lifetime (only the server timer is trusted)

| State | Transition |
|---|---|
| `idle` → `hostkey_check` → `awaiting_approval` → `awaiting_secret` → `authenticating` → `connected` | Failure·cancel·timeout at any step → `closed`. On authentication failure, return to `idle` without reusing the secret |
| `connected` → `detached` | WS of the owning device has all disconnected. If there is no `room.attach` (re-checks revocation·permissions·lifetime) within **2 minutes** → `closed` |
| `connected` → `expiring` → `closed` | **10 minutes** without user action; **60 minutes** from successful connection (cannot be extended). `session.expiring` 1 minute before |

- "User action" = only `input.submit`, `approval.sign`, `session.keepalive` (the "Keep watching" (계속 보기) the user pressed). Output, log growth, ping or sync do not count.
- A remote session is **owned by the device that connected it**. Other devices with `view` permission only see the state; to issue commands, the owning device must disconnect and then connect with its own secret (one active session per room).
- Revocation·emergency block·room deletion·key deactivation·Bridge shutdown → new commands blocked immediately, attempt to cancel running commands, close SSH/DB connections. The UI states that termination of remote detached processes is not guaranteed.
- Limits (enforced by server): active remote sessions 8 per Bridge, 4 per device. Policy values set on the PC can only be **lowered**.

### 3.3 SSH client (russh)

| Item | Design |
|---|---|
| Host key | Compare in `check_server_key` against the trust store (host·port·algorithm·SHA256 fingerprint). **Not present → abort connection + `hostkey.pending` (awaiting PC approval)**; different → abort + warning, no automatic update. Secrets are not requested before approval |
| Authentication | password, keyboard-interactive (`secret.request` for each prompt), encrypted key (publickey). No requests for agent, agent forwarding, X11, or port forwarding |
| Keys | Encrypted OpenSSH file in the Bridge key folder (named `keyId`) decrypted in memory only via `ssh-key` → authenticate → drop immediately. Format: OpenSSH `aes256-ctr`/`aes256-gcm` + `bcrypt-pbkdf` only. Algorithms: ed25519, ecdsa-p256/p384 (RSA in §10) |
| Command execution | New exec channel for every command, **no PTY request**, stdin immediately EOF (interactive programs end). The string sent is one line "cd into managed cwd, exit 97 on failure", followed on the next line by the user's original text as-is. This wrapper is shown in the preview |
| cwd | The managed cwd changes only through `cd <path>` and the folder navigation UI. After moving, `cwd.updated{verified:true}` from the `pwd -P` result. A `cd` inside a compound command is valid only within that command (shown in UI). Supported shells: POSIX family (bash, dash, zsh). The shell is checked at connection; direct commands are disabled for others |
| SFTP | Listing (limit 2,000 entries), last N lines of a registered log path (limit 1,000 lines / 1 MiB), log subscription via SFTP size polling (1 second, up to 30 minutes). No going through a shell |
| Cancel | Channel `signal INT` → 3 seconds later channel close. Result is `cancelled` or `unknown` (server may ignore the signal) |
| Tunnel | `channel_open_direct_tcpip(dbHost, dbPort)`. Only **one** destination: the host:port registered in the DB profile. If the server refuses forwarding, an explicit error |

### 3.4 MySQL (mysql_async `Conn`, Pool prohibited)

- TLS required: `rustls-tls` + `ring`, `default-features=false`. The server certificate is pinned to the CA registered on the PC or to a self-signed leaf. Mismatch → block. Connections without TLS and `accept_invalid_certs` are prohibited.
- Right after connecting: `SET SESSION transaction_read_only=ON` (read-only profile), `max_execution_time=30000`, autocommit. Explicit transactions are excluded from the MVP (`BEGIN` is refused even after approval).
- Cancel: at the time of connection, while the password is in memory, a **second control `Conn`** is also opened → `KILL QUERY <id>`. If the working connection returns error 1317/3024, `cancelled`; if it finishes first, `completed`; otherwise `unknown`.
- Tunnel: using the patched mysql_async `Conn::new_on_stream`, TLS is opened directly over the SSH channel (`TunnelStream`). There is no local listener (2026-12-03; see the "DB types and MySQL library" section below, which reflects this). The TLS name is the profile's `tlsServerName`.
- Results: `db.result.rows` in batches of 50 rows; limit 200 rows / 2 MiB / 4 KiB cell preview. If exceeded, fetch stops + `result.truncated`. No automatic `COUNT` or `LIMIT` is appended.

### 3.5 `@c` router and general lookup parser

- The client sends `{mode: "query"/"direct", text}`, where `text` is the original input. Bridge classifies again: direct only when it is exactly `@c` followed by (U+0020 or U+000A) **from the first byte**. Leading spaces, `@C`, full-width characters, `@cat`, and code blocks → not direct. If `mode` and the classification differ, `proto.invalid` (nothing is executed).
- General lookup uses only fixed sentence patterns (token rules, no LLM). Unsupported sentence → `query.unsupported{suggestions}`, with no shell/SQL fallback.

| Room | Sentence pattern | Execution |
|---|---|---|
| SSH | `` `<경로> 파일목록 보여줘` `` (show file list of `<path>`), `` `<경로>로 이동` `` (move to `<path>`), `` `상위 폴더` `` (parent folder), `` `현재 위치` `` (current location) | SFTP readdir / managed cwd change (verified) |
| SSH | `` `<파일> 마지막 <N>줄 보여줘` `` (show last `<N>` lines of `<file>`), `` `<파일> 실시간 로그 보여줘` `` (show live log of `<file>`), `` `로그 중지` `` (stop log) | Only registered log paths, SFTP |
| DB | `` `테이블 목록 보여줘` `` (show table list), `` `<테이블> 구조 보여줘` `` (show structure of `<table>`), `` `<테이블> 처음 <N>개 보여줘` `` (show first `<N>` rows of `<table>`) | Fixed `information_schema` query, values bound, identifiers quoted in backticks only for names present in metadata |

- Path: NUL and control characters prohibited, 1,024 B or less, normalized relative to the managed cwd. Not appended to a shell string.

### 3.6 Critical command classifier (D1, allowlist, fail-closed)

The result is only one of two values: `AutoReadOnly` or `NeedsApproval{reason}`. **`AutoReadOnly` is returned only when every condition passes positively.** Parse errors, excess length, disallowed characters, panic (`catch_unwind`), and classifier version mismatch all produce `NeedsApproval`. If the room policy has `strict=true`, it is always `NeedsApproval`. Risk flags sent by the mobile app are ignored. Even when a command runs without approval, the room ACL `exec` permission is still required.

**Shell (SSH):**
- Original text ≤ 512 B, printable ASCII characters only, tokens ≤ 32, separated by spaces only.
- Allowed characters are only alphanumerics and `. _ / , : = + @ % -`. If even one other character is present (semicolon, ampersand, pipe, angle brackets, backtick, dollar, bracket types, asterisk, question mark, tilde, exclamation mark, hash, quotes, backslash, line break), approval is required. This blocks `;`, `&&`, `||`, redirection, command substitution, variables, pipes, glob and quotes all at once.
- The first token is a name without a path and must be in the table below. `sudo`, `su`, `env`, `xargs`, `find`, `rm`, `mv`, `chmod`, `kill`, `systemctl`, etc. are not in the table, so approval is required.
- Options also use a **per-command allow list**. Bundled options (`-la`) are checked letter by letter; `--x=y` is matched by name only. Unknown option → approval required.

| Command | Allowed options | Notes |
|---|---|---|
| `ls` | `-a -l -h -t -r -S -1 -d -F` | `-R` (recursive) requires approval |
| `pwd`, `whoami`, `id`, `hostname`, `uptime`, `uname` | None (only `uname` takes `-a -r -m`) | `date` is excluded because of `-s` |
| `cat`, `head`, `tail`, `wc`, `stat` | head/tail `-n N` (≤ 100,000), `-c N` (≤ 1 MiB); wc `-l -c -w` | Must have at least one file operand (if none or `-`, it reads stdin, so approval is required). `tail -f/-F` requires approval (use log subscription) |
| `grep` | `-i -n -v -c -l -E -F -w` | Must have both pattern and file. `-r` requires approval |
| `df`, `du`, `free`, `ps` | df/du `-h -s`, free `-h -m`, ps `-e -f` | `du` must have `-s`, and `/` is not allowed. Interactive ones such as `top` are excluded |

- **Path operands (updated 2026-12-03, classifier version 3):** Normalized by looking only at characters: absolute paths relative to `/`, relative paths relative to the managed cwd (`.`, `..`, repeated `/`). If the first component starts with `dev`, `proc` or `sys` (case-insensitive), approval is required. When the cwd is under those, `ls` and `du` without operands also require approval. If the cwd is unknown, relative paths and `ls`/`du` without operands all require approval.
- **POSIX check:** The shell allow list assumes a POSIX host. It applies only when the session's POSIX probe (`bridge-remote` `init_shell`) has passed (`RoomPolicy::posix_verified`, default false); otherwise every shell command requires approval.
- `ps -ef` is left as auto-run. It has no operands and shows only the process list that account can already see. Command-line arguments of other users may contain secrets, so if needed mount `/proc` with `hidepid` or use a restricted account.
- **Re-classification right before execution:** Auto-allowed commands start only via `route::start_direct`. The original text is re-classified with the rules, room policy and cwd at that moment; if it is no longer `AutoReadOnly`, or the recorded classifier version differs, it is rejected (`approval.stale`) and not executed. `CommandBook::start` starts only commands approved by signature.

**SQL (DB, only on read-only profiles):**
- Original text ≤ 4 KiB, own tokenizer (no external SQL parser crate). One statement (only one trailing `;` allowed).
- First keyword: `SELECT`, `SHOW TABLES/DATABASES/COLUMNS/INDEX/CREATE TABLE`, `DESCRIBE`/`DESC`, `EXPLAIN SELECT` (`EXPLAIN ANALYZE` is excluded because it actually executes).
- Approval required: comments (`--`, hash, block comments, `/*!` executable comments), double quotes (ANSI_QUOTES ambiguity), user variables and `:=`, `INTO`, `FOR UPDATE`/`FOR SHARE`/`LOCK IN SHARE MODE`, non-ASCII outside strings, **every function call outside the allow list** (`name(`). Allowed functions: `COUNT SUM MIN MAX AVG COALESCE IFNULL LOWER UPPER LENGTH`. Therefore `SLEEP`, `BENCHMARK`, `GET_LOCK`, `LOAD_FILE`, and user-defined functions require approval.
- For every `@c` SQL on a profile that is not read-only, approval is required.
- **Dialect-specific rules (updated 2026-12-03, classifier version 3):** Details are in the module documentation of `crates/bridge-rooms/src/classify_sql.rs`. Common to all: prohibited words, prohibited prefixes and sensitive-name checks are applied case-insensitively even to quoted identifiers (`"SYS"`, `` `mysql` ``, `"pg_read_file"`), and `WITH` (including recursive, excluding subqueries inside) requires approval in every dialect (owner rule: one simple SELECT).
  - MySQL/MariaDB: `mysql.*`, `performance_schema.*`, `sys.*`, `information_schema.processlist`, and the MariaDB `seq_N_to_M` virtual tables require approval. `SHOW GRANTS` and `SHOW PROCESSLIST` are not allowed sentence patterns.
  - PostgreSQL: allowed patterns are `SELECT`, `EXPLAIN SELECT`, `SHOW <name>` (excluding `SHOW ALL`), `TABLE <name>`. `pg_authid pg_shadow pg_user_mapping(s) pg_stat_activity pg_settings pg_file_settings pg_hba_file_rules pg_ident_file_mappings pg_subscription` require approval. Only fixed keywords are allowed as the word directly before a string (type literals such as `regclass 'x'`, `xml '<a/>'`, `public.t 'x'` run a type input function, so they require approval). Only `DATE`, `TIMESTAMP`, and `INTERVAL '…'`, which are commonly used in date conditions, remain (they are built-in types with no side effects, and `DATE` is interpreted the same way as the already-allowed `::date`).
  - Oracle: `NEXTVAL`·`CURRVAL` (writes that advance a sequence), `CONNECT BY`, `MODEL` require approval. All objects whose name contains `$` (`V$*`, `GV$*`, `X$*`, `USER$`) and `DBA_*`, `CDB_*`, `SYS.*` also require approval.

**Residual risk (recorded in THREAT_MODEL):** The classifier only reduces accidents. The final line of defense is a **read-only DB account and session** and a **non-root, restricted SSH user**; output limits and time limits are in `bridge-remote`.
- Remote alias·function·PATH tampering: bash may read `.bashrc` even for non-interactive ssh commands, so `ls` may behave differently. Because of the request document's principle of not changing the original text, it is not wrapped with `command -p` (§10). Only an attacker who has already taken over that account can do this.
- Reading secret files (`~/.ssh/id_*`, `.env`) with `cat`·`grep`: if within the account's permissions, they are read without approval. The result is not stored, but remains on screen and in memory. To prevent this, set the room to `strict`.
- Path checks look only at characters. Symbolic links or bind mounts pointing to `/proc` or `/dev` cannot be blocked. Block them with a restricted account.
- If a SELECT calls a stored function through a view, writes are possible → block with `transaction_read_only=ON` and a **read-only DB account**. Since Bridge cannot verify account permissions, it warns on the PC registration screen. The sensitive catalog list does not cover every view and synonym, so also narrow that account's query permissions.
- Heavy SELECT (large joins or Cartesian products) or reading large files: load·DoS. Mitigated only by `max_execution_time`/`statement_timeout`, `bridge-remote` output limits and time limits, and cancellation.

### 3.7 Approval challenge and signature

- `approval.challenge` fields: `challengeId`, `kind` (`ssh.connect`/`ssh.exec`/`db.connect`/`db.query`), `bridgeId`, `deviceId`, `roomId`, `sessionId`, `generation`, `target` (`user@host:port` or `user@host:port/db`), `cwd`, `keyId?`, `text` (original, for display), `textDigest` (`sha256:` hex), `nonce` (32 B), `expiresAt` (**30 seconds**).
- The signing input is assembled natively from the fields directly (Dart cannot pass bytes): `LP("agettalk-approve-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(challengeId) ‖ LP(kind) ‖ LP(roomId) ‖ LP(sessionId) ‖ LP(u64be generation) ‖ LP(target) ‖ LP(cwd) ‖ LP(keyId or empty value) ‖ LP(SHA-256(text)) ‖ LP(nonce) ‖ LP(expiresAt)`. `LP` is the same as PROTOCOL §2.1. Signature = ECDSA P-256, **SHA-256 once**, DER. The open question in ADR-0005's "remaining work" about hashing once or twice is settled by this.
- The native side checks `SHA-256(text) == textDigest`, shows kind·target·the first 200 characters of the original text on the OS prompt, and then signs.
- Bridge verification (all must pass for CAS `pending→consumed`): challenge exists, not expired, unused; TLS principal = deviceId; signature verified with the approval key **that the PC approved**; room·session·generation·cwd·target match the current values; room ACL `exec` (or `connect`). Failure, cancel or expiry → not executed. One challenge = one command. 4 pending challenges per device.
- Connection approval: both password and key connections send `secret.request` only after `ssh.connect`/`db.connect` is signed (request document §2A order). For key connections, `keyId` goes into the signature.

### 3.8 Command state machine

`prepared` → (`AutoReadOnly`) `authorized` or `awaiting_auth` → `authorized` → `executing` → `completed`/`failed`/`cancelled`/`unknown`. Also `rejected` (policy·permission) and `expired` (challenge).
- One execution per remote session, no waiting queue (if running, `room.busy`). Old approvals cannot be reused.
- If the response is lost after sending, WS disconnects, or crash → `unknown`; after reconnect, **no automatic re-execution**.
- The audit record is written before `executing`; if the write fails, nothing is executed (request document §8).

### 3.9 Audit records (add kinds to the existing audit log)

| Recorded | Not recorded |
|---|---|
| Time, deviceId, roomId, sessionId, requestId, kind, target, policy (`auto_readonly`/`approved`/`denied`), signature verification result, result (exit code, row count, error code, `unknown`), command name (`ls`) if it is an allow-list command | Passwords·key passphrases·decryption keys, original command or SQL and its digest (short commands can be traced back from the digest), result body, file contents, raw remote error messages (codes only) |

## 4. Protocol changes (new `docs/PROTOCOL.md` §10)

- Envelope `protocolVersion` stays 1 (unreleased). Adds `capabilities: ["rooms.v1","ssh.v1","db.v1","approve.v1"]` to `hello`, and mobile hides screens for features not present. `"v":1` for each new event payload.
- Remote output and results are **not sync replay targets** (not stored). On reattach, `stream.gap` reports the missing interval.

| Client → server | Payload summary | Permission |
|---|---|---|
| `room.create` | `{kind, name, envLabel, target, authMethod, keyId?}` (PROTOCOL §9 naming rules) | `room.create` |
| `room.delete`, `room.attach`, `room.disconnect` | `{roomId}` | Room ACL |
| `room.connect` | `{roomId}` → host key check → `approval.challenge` | `connect` |
| `secret.submit` | `{attemptId, field, value}`. value ≤ 1 KiB. Logging of this type is prohibited; after parsing, zeroize the original buffer | Device of that connection attempt |
| `input.submit` | `{mode, text}` (`text` ≤ 16 KiB) | `query` / `exec` |
| `approval.sign` | `{challengeId, signature}` (base64 DER ≤ 128 B) | Device of that challenge |
| `command.cancel`, `log.stop`, `session.keepalive` | `{roomId, requestId?}` | Room ACL |
| `approvalKey.enroll` | `{spkiDer, popSignature}` → `pending` (awaiting PC approval) | Connected device |

Server → client: `room.state`, `connection.state`, `hostkey.pending{fingerprint}`, `secret.request{attemptId, fields}`, `session.expiring{remainingMs}`, `session.ended{reason}`, `cwd.updated{path, verified}`, `command.prepared{requestId, policy}`, `approval.challenge`, `command.state`, `output.chunk{requestId, stream, text, seq}`, `log.batch`, `stream.gap`, `result.truncated`, `sftp.list`, `db.result.schema{columns}`, `db.result.rows`, `db.result.done{rowCount, affected?, elapsedMs}`, `query.unsupported`.

| Limit (`limits.rs`) | Value |
|---|---|
| `output.chunk` / output per command | 32 KiB / 1 MiB, then truncated + `result.truncated` |
| `log.batch` / server log buffer | 200 lines·64 KiB / 5,000 lines |
| DB cell | Tagged format `{t: null/int/dec/str/bytes/dt/json, v?, len?, trunc?}`. Numbers as strings (precision preserved), times as original text without conversion, BLOB only length and type |
| Password attempts | 5 failures per (device, room) → 15-minute lock; delay 1→8 seconds per failure. 30 per hour across the whole Bridge |
| Output sanitization | Same ANSI·control character·OSC removal as existing `message.output`, then sent |

New error codes: `room.busy`, `room.closed`, `room.expired`, `hostkey.unknown`, `hostkey.mismatch`, `auth.remote_failed`, `approval.signature_invalid`, `approval.key_not_enrolled`, `query.unsupported`, `db.tls_required`, `tunnel.denied`.

## 5. Mobile (Flutter + native)

### 5.1 Dart

| File (planned) | Content |
|---|---|
| `lib/protocol/rooms.dart`, `remote_events.dart` | §4 type parsers (using existing `json_guard`·`limits`) |
| `lib/session/bridge_session.dart` | Session on `PinnedConnection`: hello·capabilities·sync·clientRequestId correlation |
| `lib/session/room_store.dart` | Replaces `DemoStore`. Results kept in memory only, cleared on app lock or exit |
| `lib/ui/screens/room_create_screen.dart` | Kind selection, SSH/DB/tunnel inputs, key selection (name·fingerprint) |
| `lib/ui/widgets/secret_input_sheet.dart` | `obscureText`, `enableSuggestions:false`, `autocorrect:false`, no autofill, `enableIMEPersonalizedLearning:false`, no copy menu. On submit·cancel·background, clear the controller and dispose |
| `lib/ui/widgets/ssh_header.dart` | `운영 · app-server · support@host · /home/test`, connection state, remaining time, cwd verification status (`확인 불가`/`이전 정보`), path copy·up·refresh·disconnect |
| `lib/ui/widgets/command_input.dart` | When `@c` is typed, shows the "Direct command / Direct SQL" (직접 명령/직접 SQL) mode; no send on Enter; execute button. SQL is multi-line editing |
| `lib/ui/widgets/approval_sheet.dart` | Shows full original text·target·cwd → calls native signing. `AutoReadOnly` shows a "Read-only auto-allowed" (읽기 전용 자동 허용) badge |
| `lib/ui/widgets/terminal_panel.dart`, `log_panel.dart` | Fixed width, line wrap toggle, folding, truncation display / distinguish display pause from subscription stop, line limit, gap display |
| `lib/ui/widgets/db_result_card.dart`, `db_table_screen.dart` | Summary → row card (2–4 fields, view all fields) → full-screen table (horizontal scroll, column selection, row detail). Distinguish NULL/empty string/0/false; mark "Sorted within displayed results" (표시된 결과에서 정렬) |

- Keep `demo/` only as test fixtures and remove it from the app startup path. No new pub packages (tables are implemented directly).

### 5.2 Native approval key

| | Android (Kotlin, `ApprovalKeys.kt` in the existing folder) | iOS (Swift, new) — **unverified (Mac build required)** |
|---|---|---|
| Key | Separate alias `agettalk.approve.<bridgeId>.<rand>`, P-256, `PURPOSE_SIGN`, `SHA256`, `setUserAuthenticationRequired(true)`. API 30+ `setUserAuthenticationParameters(0, BIOMETRIC_STRONG or DEVICE_CREDENTIAL)`, API 29 biometric only (authentication for each use). `setInvalidatedByBiometricEnrollment(true)`. StrongBox→TEE reuses `StrongBoxFallback` | `SecKeyCreateRandomKey` + `kSecAttrTokenIDSecureEnclave`, `SecAccessControl(.privateKeyUsage + .userPresence)` (§10), `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` |
| Prompt | **Platform** `android.hardware.biometrics.BiometricPrompt` + `CryptoObject(Signature)`. No download needed, keep `FlutterActivity` | Pass `LAContext` (reuse time 0) to the key operation |
| Signing | `SHA256withECDSA` (DER) | `.ecdsaSignatureMessageX962SHA256` (DER) |
| Channel | `approval.enroll`, `approval.sign{fields}`, `approval.delete`. No arbitrary byte input | Same channel names and format |
| Screen protection | `FLAG_SECURE` on secret input and result screens; Dart locks the UI when entering background | Hides app-switcher screen (SceneDelegate) |

- Besides the approval key, iOS also needs the **entire unimplemented mTLS** of ADR-0005 (Secure Enclave TLS key, CSR, `URLSessionWebSocketTask` + client identity, SPKI pin, TLS 1.3 minimum, no session reuse) in order to connect to Bridge.
- Bridge verification: at registration it accepts and stores only the P-256 SPKI; signatures are verified with ring `ECDSA_P256_SHA256_ASN1`. Key attestation is not verified, so "a key bound to biometrics" is **the app's claim** (§6 T32).

## 6. Security (additions to THREAT_MODEL)

| # | Scenario | Defense | Residual risk |
|---|---|---|---|
| T32 | Someone briefly holding an unlocked phone runs a critical command | Signature with a key bound to user authentication, 30 seconds·one-time, bound to target | allowlist read commands run without approval (D1). Attestation not verified |
| T33 | Dart tampered with to get a different command approved | Native side recomputes the digest, shows the original text, then signs | OS prompt character limit |
| T34 | Approval key replaced using only the TLS key | Approval key enrollment requires PC approval | Malware of a user on the same PC |
| T35 | Classifier bypass (`ls;rm`, Unicode, SQL comments) | Positive allowlist, every error → approval required, table-based tests | §3.6 residual risk |
| T36 | SSH server impersonation·host key replacement | Fingerprint pinned, first use requires PC approval, changes blocked | Owner does not compare the first fingerprint |
| T37 | MITM on the DB path (including the segment behind the tunnel) | DB TLS required + certificate pinning | — |
| T38 | Internal network scanning through the tunnel | One destination per profile, new targets require PC approval | Risk of the approved target itself |
| T39 | Password remaining in memory or in dumps | `Zeroizing`, Debug masking for the `Secret` type. DB: the patched mysql_async clears the password once authentication finishes (`Conn::opts().pass()` becomes `None`), and also clears the authentication packet buffer | russh internal `String`, rustls internal buffers and stack temporaries during mysql_async authentication, Dart `String`, WER dumps (same as T21) |
| T40 | Remote password guessing after opening the port | mTLS first, §4 attempt limits | Interaction with the remote server's account lockout |
| T41 | Malicious escapes or links in output | Existing sanitization, no automatic links or clipboard | — |
| T42 | Session extended indefinitely by log subscription or heartbeat | Server timer counts only user actions | — |

- **Fail-closed:** host key or DB certificate unregistered/mismatched, signature verification failure, classification failure, audit write failure, unknown session state, driver error → not executed, connection closed. Time is measured with a monotonic clock.
- **Never store or log:** passwords, key passphrases, decryption keys, OTP responses, original commands and SQL (including in audit), result bodies and file contents (both mobile and Bridge), `secret.submit` frames. They are not put into the mobile Keychain/Keystore either.

## 7. PC side

| Feature | Now (before A30 admin server) | After A30 slice 4·5 |
|---|---|---|
| SSH key import | daemon console `sshkey import <경로>`: open without following links, checks encryption status·format·algorithm, rejects plaintext keys, copies to key folder (`bridge-storage` ACL, file name is keyId), only metadata goes into the record | admin IPC `sshKey*` (list·deactivate·delete), shows which rooms use it |
| Host key·DB certificate approval | console `hostkeys`, `hostkey approve <id> <지문 앞 8자>` | GUI approval screen (full fingerprint) |
| Approval key enrollment | console `approvalkeys`, approve after comparing the 6-digit code | GUI |
| Rooms·permissions | console `rooms`, `room grant <roomId> <deviceId> <perm>` | GUI room management |

- **Coordination with A30:** `bridge-admin/src/proto.rs`, `bridge-daemon/src/admin/*`, and `main.rs` are not touched until A30 slice 4·5 is complete. Console commands go in `bridge-daemon/src/rooms/console.rs`, and only a single call line goes into `main.rs` after A30 slice 5. The new admin messages are defined as a separate appendix following the A30 §3 wire rule (fixed first frame unchanged).
- Backups contain only the encrypted key files. The screen shows that remote `authorized_keys` remain even after the key is deleted from Bridge.

## 8. Slices

| # | Content | Main files | Size | Owner | Review | Quick core test |
|---|---|---|---|---|---|---|
| S1 | Room core: model·ACL·lifetime·state machine·challenge verification + protocol | New `crates/bridge-rooms/{room,acl,lifecycle,command,challenge}.rs`, `bridge-protocol/{messages,limits}.rs`, `PROTOCOL.md` §10 | 1,200+ lines with tests | senior-coder | **Solo** | Reject forged·expired·reused·target-changed signatures; with a fake clock, 10/60/2 minutes; output does not extend idle |
| S2 | Router·general lookup parser·classifier | `bridge-rooms/{route,classify_sh,classify_sql}.rs` | 800 lines + test table of about 300 rows | senior-coder | **Solo** | Every bypass in the table (`ls;rm`, `$(..)`, full-width `@c`, `/*!`, `SLEEP(`, `INTO OUTFILE`, `EXPLAIN ANALYZE`) → `NeedsApproval` |
| S3 | SSH adapter + PoC | New `crates/bridge-remote/{ssh,sftp,exec,tunnel,secret}.rs` | 1,200 lines | senior-coder | **Solo** | Host key unregistered/mismatched → stop before secret request; release key reference after authentication; wrong password, corrupted key |
| S4 | MySQL adapter + PoC | `bridge-remote/mysql.rs` | 900 lines | senior-coder | **Solo** | No TLS / certificate mismatch blocked, KILL cancel result, 200-row truncation, tunnel destination fixed |
| S5 | daemon connection·storage·audit·PC console | `bridge-daemon/src/rooms/*`, `service.rs` dispatch, `state.rs`, `bridge-storage` records, `THREAT_MODEL.md`, `SECURITY_REQUIREMENTS.md` | 1,500 lines | senior-coder | **Solo** | On revocation·emergency block, remote sessions end; on audit failure nothing is executed; 0 secret strings in logs |
| S6 | Flutter real connection·rooms·UI | §5.1 files, `main.dart` | 2,500 lines | 6a session·storage: senior-coder / 6b screens: implementer | 6a solo, 6b reviewed together with S7 | Fixture event parser, secret controller cleanup, `@c` detection Dart = Rust vectors |
| S7 | Android approval key·screen protection | `ApprovalKeys.kt`, `SecurityChannels.kt`, `MainActivity.kt`, Dart channel | 600 lines | senior-coder | **Solo** | JVM: signing input assembly vectors (same as Rust), arbitrary bytes rejected |
| S8 | iOS mTLS + approval key | `ios/Runner/Security/*.swift`, `AppDelegate.swift` | 1,800 lines | senior-coder | **Solo** (code reading only) | **Unverified (Mac build required)** |

- **Parallel:** S1 → S2 in parallel (after the skeleton is created). S6a·S7·S8 can run in parallel with S1·S2 once the PROTOCOL §10 draft is fixed (no file overlap). S3·S4 run in parallel after crate download approval and test server preparation (the tunnel part of S4 comes after S3). S5 comes after S1–S4, so files do not overlap with A30 slice 4·5. S6b comes after S6a.
- Only one slice changes `Cargo.toml`·`Cargo.lock` at a time (S1: add members; S3·S4: external crates). Align the order with A30 slice 1.
- Shared test vectors: the `approve-v1` signing input and `@c` detection cases are fixed in PROTOCOL §10 (same values for Rust·Kotlin·Swift·Dart).
- **One full test at the end:** `cargo test --workspace --locked`, `flutter test`, Gradle JVM tests, `BridgeInteropTest` (record new hashes), test SSH·MySQL integration tests. All work files and TEMP on the D drive.

## 9. Owner deliverables and checklist

- Deliverables: Android debug APK, Bridge executable (SHA-256 recorded), iOS source only (build on Mac).
- Real-device checklist (owner does it directly):
  1. Pairing → register approval key in the app → compare the 6-digit code and approve on the PC.
  2. Create SSH room → at first connection, approve host key on the PC → enter password → check server·account·cwd at the top.
  3. `@c ls -al` runs without approval; `@c rm x` asks for the fingerprint; cancelling does not execute.
  4. Switch apps while entering the password → input is cleared and the recent-apps screen shows no content.
  5. DB room: `` `테이블 목록 보여줘` `` (show table list), `@c SELECT ... LIMIT 20`, truncation display for large results.
  6. Airplane mode for over 2 minutes → password requested again on reconnect.
  7. Revoke the device on the PC → app connection and remote session end.
  8. Record model·OS·security level·results in `SECURITY_TEST_RESULTS.md`.

## 10. What the owner must provide and decide

| Item | Recommendation |
|---|---|
| crate download: `russh` 0.65.1 or later (2026 CVE-fixed release) + `russh-sftp` + transitive dependencies (`ssh-key`, `ssh-encoding`, `ssh-cipher`, `bcrypt-pbkdf`, `aes`, `ctr`, `aes-gcm`, `p256`, `p384`, `ecdsa`, etc.). Not in cache | Approve. Crypto backend uses the `ring` feature (avoids aws-lc-rs C build), RSA feature disabled. Passing `cargo audit`·`deny` is a completion condition for S3 |
| crate download: `mysql_async` 0.37.x (`default-features=false`, `minimal-rust`, `rustls-tls`, `ring`) + transitive (`mysql_common`, etc.). Not in cache | Approve. After adding, check whether `tls12` is enabled with `cargo tree -e features -i rustls`. If enabled, fix the `Cargo.toml:40` comment and security docs, and make the service listener's TLS 1.2 rejection test mandatory |
| Test SSH server (OpenSSH, test account, password + encrypted ed25519 key, `AllowTcpForwarding yes`) | Another PC, or a VM·container on the D drive. **No production servers** |
| Test MySQL 8.4 (own CA TLS, read-only and write accounts, fake data) | Same test host. One instance opened only behind SSH, for tunnel testing |
| iOS build means | One Mac or macOS CI. If none, S8 stays "unverified" |
| Approval key enrollment method | §2.2 B (PC approval after pairing) |
| Allow device PIN as alternative | Allowed (request document §4, "allowed OS security authentication"). Android 10 (API 29) biometric only |
| Wrap allowed commands in `command -p` | Do not wrap (preserve original text). Instead, a `strict` option per room |
| RSA SSH keys | Not supported in v1 (ed25519/ecdsa only). If needed, add after review of the `rsa` crate advisory |
| mysql_async password retention | First record as "not met" and use. After PoC, decide whether to apply a `third_party` patch (clear password after connection) |
| Default room permissions | Only the creating device. Other devices are granted on the PC |
| Conditions before opening the port | Per-IP connection limit (T3 not implemented) and §4 attempt limits, passing G4 tests |

## 11. Risks and mitigations

| Risk | Mitigation |
|---|---|
| A missing classifier rule lets risky commands run without approval | Positive allowlist, table tests, solo review, `strict` option |
| The driver cannot meet requirements (secret retention, user stream not possible, signal ignored) | PoC as the first step of S3·S4. If not met, record "not met", then alternatives (patch, one-time loopback listener) |
| Integrating the `tls12` feature breaks the premise of a "TLS 1.3-only build" | Keep explicit `with_protocol_versions` + tests |
| File conflicts with A30 work (`main.rs`, `Cargo.lock`, `bridge-admin`) | Order rules in §7·§8 |
| iOS code shipped without verification | Mark as unverified in screens and docs; no iOS distribution before a Mac build |
| Password guessing·DoS after opening the port | Attempt limits, session cap, per-IP connection limit required before opening |
| Crash between approval and remote execution | Audit written first, show `unknown`, no automatic re-execution |

## Owner decisions (2026-12-02)
- **Download approval:** Download everything, including sub-dependencies: GUI eframe/egui, qrcode, winresource, and SSH/DB russh, russh-sftp, mysql_async. Pin versions exactly, and check with `cargo audit` after downloading. `CARGO_HOME` uses D (`D:\Rust\cargo`).
- **The owner prepares the test servers.** Put an OpenSSH server and a MySQL 8.4 with TLS on another PC or VM, and tell us the address and account. Production servers are not used. Until the servers are provided, proceed first with the parts that can be built without a server. Room structure, command classifier, protocol and screens fall into this.
- **Phone PIN is also allowed for risky-command approval.** If biometric authentication cannot be used, OS security authentication (device PIN) is used instead. A PIN created by the app itself is not used.
- **iOS is built and tested on the owner's Mac.** Swift code is written on this PC, and until it is confirmed on a Mac it is marked as unverified.
- **Only risky commands are approved.** Only simple read commands on the allowlist run without approval; all other commands require approval (see the classifier section above).

### Additional owner decision (2026-12-02): connection targets are registered only on the PC
- **SSH·DB connection info is registered only from the PC (Bridge) management screen or CLI.** The registered info is host, port, user, authentication method, keyId, DB name, tunnel path, and read-only flag.
- **The phone only selects a registered connection profile (`profileId`) to create a room or connect.** Messages sent by the phone have no fields for host, port, user, or tunnel info. It does not connect to unregistered targets.
- With this decision, review S1 #5 (the phone specifying an arbitrary address to bypass to the internal network or loopback) is structurally blocked. However, when registering on the PC, link-local and metadata addresses such as 169.254.x.x trigger a warning.
- Passwords and key passphrases are still entered on the phone each time you connect, as now, and are not stored.
- The approval challenge binds `profileId` and a digest of the profile content (including tunnel hops) (review S1 #6).
- **Applied (2026-12-02, S1 review fix):** Added `ConnectionProfile`·`ProfileRegistry` in `crates/bridge-rooms/src/profile.rs` (PC-only create/update/disable/restore, stable `profileId`, content digest, registration log list). `room.create` accepts only `{profileId, name, strict?}`. link-local and metadata addresses are implemented as **registration rejection** (`profile.forbidden_target`), not as a warning; loopback and LAN are allowed. Re-checking the resolved address (`is_forbidden_ip`) is the job of the connection adapters (S3/S4/S5). `profileId`·`profileDigest` go into the signing input, so the §10.3 vector changed (355 B). Details: `docs/PROTOCOL.md` §10.1–10.7.

### Additional owner decision (2026-12-02): DB types and MySQL library
- **Supported DBs are MySQL, MariaDB, PostgreSQL, and Oracle.**
- **MySQL/MariaDB uses `mysql_async`, vendored into the project and patched.** The patch has three goals:
  - Clear the password immediately after authentication finishes (zeroize).
  - Connect directly over the SSH tunnel stream (`ChannelStream`) to eliminate the one-time local forwarder.
  - Mask the password in Debug output.
  - Record the patch contents in `third_party/`, and reapply and review them at every update (same method as libsqlite3-sys).
- **PostgreSQL uses `tokio-postgres`.** This library can connect over an arbitrary stream (`connect_raw`). Check how it handles passwords, and patch the same way if needed.
- **Oracle is under review.** The owner asked about using the Java (JDBC thin) driver.
- **The SQL classifier and general lookup grammar are built per DB dialect.** Currently only MySQL grammar exists.
- **Oracle update (2026-12-03):** First review Oracle's official pure-Rust thin driver (`oracledb`, github.com/oracle/rust-oracledb). Instant Client and Java are not needed. However, it is still beta, so an exact version must be pinned. Thin mode does not support Native Network Encryption or OS authentication, so connect via TCPS (TLS) or an SSH tunnel. Before implementing, verify with a PoC: whether it can connect over an arbitrary stream (SSH tunnel), how it stores the password, its cancel capability, and dependency audit. If there are problems, vendor and patch it as with mysql_async. Java JDBC is the fallback if this PoC fails.
- **Applied (2026-12-03, mysql_async vendoring):** Five patches are included in `third_party/mysql_async` (0.37.1, `[patch.crates-io]`). Records are in `third_party/mysql_async/AGETTALK_PATCHES.md` and `AGETTALK_PATCHES.diff`. (1) `Conn::new_on_stream`: opens TLS over the caller-provided stream with the same rustls verification (roots, server name). The tunnel connection in `bridge-remote` passes `TunnelStream` as is; the one-time loopback forwarder (`db/forward.rs`) and port races are removed. Direct connection, as now, has the driver connect only to the checked address. (2) The password is kept in `Zeroizing`; at connection start it is taken from `Opts`, used only for authentication, and cleared once authentication finishes. The connection's `Opts` holds no password. Calling `change_user` without a new password refuses and sends nothing; reconnecting with the remaining `Opts` is refused by the server. (3) The authentication packet buffer, scramble, and write buffer are cleared. (4) The password is masked in Debug output of `Opts`·`Conn` etc., and also removed from URL addresses. (5) Unsupported auth plugins such as `client_ed25519`·`parsec`·`sha256_password` are rejected with `db.auth_unsupported` before anything is sent (before the patch, ed25519 panicked).
- **MariaDB:** The profile has no kind field; it is determined from the server greeting (`...-MariaDB`) (`DbSession::flavor()`). MariaDB uses `max_statement_time` (seconds, all statements), `@@session.tx_read_only` (below 11.1 there is no `transaction_read_only`), and timeout error 1969. The greeting arrives before TLS, so it can be forged, but then the peer server rejects the variable it does not know and the session closes (fail closed). Not yet tested against real MariaDB or MySQL servers.
- **Applied (2026-12-03, PostgreSQL):** `db::pg` in `bridge-remote` (`PgTarget`, `PgConnector`, `PgSession`). Uses tokio-postgres 0.7.18 with `default-features = false` (no `runtime`: the driver cannot resolve names or connect by itself), vendored together with postgres-protocol 0.6.12 in `third_party/` and patched (record: `third_party/tokio-postgres/AGETTALK_PATCHES.md`). The original keeps the password in `Config` as a plaintext `Vec<u8>` (not cleared), automatically answers `password` (plaintext) and `md5` requests, and logs SQL, parameters and notices. Patches: (P1) password `Zeroizing`; `Config::connect_raw_once` takes it out before connecting and clears it right after authentication; (P2) only SCRAM-SHA-256 is allowed, and `trust`, `password`, `md5`, etc. are rejected before anything is sent (`db.auth_unsupported`); (P3) SQL·parameter·notice logging removed; (P4) SCRAM intermediate values zeroized. Connection: a direct connection sends over TCP only to the address we checked; the tunnel passes `TunnelStream`. TLS is `sslmode=require` + our own rustls connector (TLS 1.3 only, profile anchor only as root, server name verified, ALPN `postgresql`, no resumption, no channel binding used). Startup `options` include `statement_timeout` (30 seconds), `idle_in_transaction_session_timeout` (60 seconds), and `default_transaction_read_only=on` if read-only; after connecting, `SET statement_timeout` and `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY`; and after connecting and after every statement, it is rechecked with `VERIFY_SQL` (session closed on mismatch). Only the extended query protocol is used (the simple protocol is not used, since PostgreSQL can prepare every statement this adapter executes); multiple statements are rejected by the server's Parse (42601). Explicit transactions (`BEGIN`, `START`, `COMMIT`, ...) and `$n` in `@c` SQL are rejected before sending. Cancel opens a new connection to the same target via `CancelToken` (a new channel if tunneled), verifies TLS, then sends the request. 57014 → `Cancelled`/`TimedOut`; if it finishes first, `Completed`; no response → `Unknown` and the session is closed. Result limits are the same as MySQL (200 rows, 2 MiB, 4 KiB cells). Values are interpreted directly from binary format per OID: `bool` has a separate tag, `numeric` is a string, `timestamptz` is UTC with `+00`, `bytea` is size only; types not interpreted (arrays, composite, range, `money`, etc.) become `other` (type name and size). Errors are `RemoteError::DbSqlState` (SQLSTATE only), and 28P01·28000 are `auth.remote_failed`. **Remaining work (S5):** the result format differs from MySQL (`PgResult`/`PgCell`, `bool`·`other` tags). Decide whether to add `bool`·`other` to the PROTOCOL §10 cell tags or merge into a common format. MySQL's `DbTarget::from_registry` does not yet check the dialect (passing a PostgreSQL profile fails at the MySQL handshake and closes). `connect_tunneled` takes an `Arc<SshSession>` (for the cancel channel, a weak reference). Not yet tested against a real PostgreSQL server.
- **Applied (2026-12-03, PostgreSQL review fixes):** (1) Size: the patched codec checks only the header and rejects server messages over 16 MiB (errors·notices·notifications·auth 64 KiB, `ParameterStatus` 8 KiB) and closes the session (`db.session_policy`). At startup, up to 128 `ParameterStatus` and up to 32 notices. For results, the 2 MiB budget is checked per cell; for rows over the budget, the remaining columns are not interpreted. `numeric` strings up to 1024 characters (over that → `other`). MySQL also: `max_allowed_packet` 64 → 16 MiB, budget checked per cell, `DECIMAL`·integer string 128-character limit, and mysql_async patch P7 (what was previously preallocated based on the server-declared column count is limited to 65535 columns·16 MiB definition). (2) Read-only profile: each statement is wrapped in `BEGIN READ ONLY` … `COMMIT` (on failure·cancel·timeout, `ROLLBACK`); a first keyword of `DO`·`CALL`·`SET`·`RESET`, and `set_config`, are rejected before sending. **The DB role for a read-only profile should have only SELECT** (these are defense in depth). (3) `VERIFY_SQL` uses only `pg_catalog.current_setting` and `OPERATOR(pg_catalog.=)`, and fixes `search_path`·`current_user`·`session_user` right after connecting and compares them after every statement. (4) SCRAM channel binding (`tls-server-end-point`): if the server offers `-PLUS`, it must be used; the default rejects servers that do not offer it (`db.channel_binding_required`). Relays that terminate TLS, such as PgBouncer, RDS Proxy, and Cloud SQL Auth Proxy, hit this default. A per-profile relaxation was made via `PgTarget::with_channel_binding(PgChannelBinding::IfOffered)`, but **there is no field yet to store that setting in the profile** (it requires bridge-rooms and storage changes, a decision for S5). Iteration count 4096..=100000. (5) Simple query and batch text logs removed. (6) Servers that do only TLS 1.2 → `db.tls_version` (distinguished from the certificate problem `db.tls_untrusted`). If the `runtime` feature is enabled, the build fails (checked at compile time). Records: `third_party/tokio-postgres/AGETTALK_PATCHES.md` P5–P7, `third_party/mysql_async/AGETTALK_PATCHES.md` P7.

## S5-1 implementation result (2026-12-03, implementation agent report, before independent review)
Only the PC-side registry and storage were done. The phone-side connection (`room.create`, `secret.submit`, `@c` execution, events) is S5-2.
- **Storage (schema 3):** Connection profile (all `ProfileSpec` fields, dialect, `DbTlsTrust`, registration log, inactive flag, digest), SSH host keys (trusted·pending, host·port·algorithm·fingerprint), encrypted SSH private keys (the imported file as-is + name·fingerprint·algorithm·cipher·date), per-device approval public keys (pending·approved, 6-digit code nonce), and rooms (room ID, profileId, creating device, ACL) are all stored as **sealed records**, per table, and root covers them. There are no plaintext columns. Details are in `storage-rollback-and-acl.md` appendix 9.
- **Key storage location (differs from §2A):** The request document says "a file named by keyId in a Bridge-only key folder", but the encrypted key file was placed as-is into the storage inside the data folder (SQLCipher + record seal + root + anchor), instead of a separate file. It is within the same data-folder ACL, add/delete are atomic in one commit, rollback and substitution are detected, and there is no need to reopen a file path (no symlink or path-substitution surface). In backups it goes in only in encrypted state, together with the data folder. When reading a key file on the PC, only an absolute path is accepted, reparse points are not opened (`FILE_FLAG_OPEN_REPARSE_POINT`), only regular files are read, and it reads through the same handle.
- **daemon:** `RoomsState` in `crates/bridge-daemon/src/rooms/` (ProfileRegistry, record copy, rooms·ACL, ChallengeBook) is read from storage at startup (records with a mismatched digest or that violate rules, and approval keys of revoked or unregistered devices, are not used). PC changes go through `BridgeHandle::config_change`: read file → check (a rejection changes nothing, including unsaved revision) → `Work::Config` approval → check again → save → memory. When the save result is unknown, only tightening changes (deactivate·delete·forget·revoke) are applied to memory.
- **Host keys:** `DaemonHostKeys` implements `bridge_remote::hostkey::HostKeyStore`. An unknown key goes into the pending list (in memory immediately, disk stored separately), and a different key for an address that has a trusted key is not placed in pending (mismatch). The PC must approve by **full fingerprint** to trust it.
- **Approval keys:** `ChangeRequest::ApprovalKeyEnroll` (called by S5-2 from `approvalKey.enroll`) → PoP verification → 6-digit code from the server nonce → pending. The PC approves by entering the code from the phone (constant-time comparison). One approval key per device (approving a new one deletes the previous one).
- **Revocation·emergency block:** `cut_off` calls `Rooms::device_cut` (removes the approval key from memory immediately, `invalidate_device`), and `lock` calls `Rooms::emergency_locked` (`invalidate_all`). The storage revocation commit deletes that device's approval key in the same commit, and rejects storing approval keys for revoked or unregistered devices. Profile edits·deactivation call `invalidate_profile`. **S5-2 hook:** `RoomsState::stop_sessions(SessionScope)` — currently it only invalidates challenges. Session termination goes here (inside the mutex, no await).
- **admin protocol (added to v1):** read `profilesList`·`sshKeysList`·`hostKeysList`·`approvalKeysList`; change `profileCreate`·`profileUpdate`·`profileDisable`·`sshKeyImport`·`sshKeyRemove`·`hostKeyApprove`·`hostKeyForget`·`approvalKeyApprove`·`approvalKeyRevoke`. All changes are sent only as `Action`, and answered with `configSaved` after saving. 14 new error codes and `operationKind` `configSave`. Rule table: `error_rule`·`config_error_rule`·`not_started_rule` (no wildcards). Files are sent only by path, and the daemon reads them (4 KiB request limit).
- **CLI:** `agettalk-admin profile|key|hostkey|approvalkey …`. Apart from listing and key import, interactive confirmation is required (yes, full ID, host:port, the 6-digit code from the phone + yes).
- **admin-view (to do in the G-slice):** For now only the strings for new error codes·results·operation kinds (`text::error_code`, `text::ok_result`, `text::config_saved`, `text::operation_kind`) were added. Screens to add: profile list·registration·edit·deactivation (show target, guidance on forbidden targets, read-only account warning, TLS certificate file selection); SSH key list·import (file selection)·delete (authorized_keys guidance); host key list·approval (full fingerprint comparison)·forget; approval key list·approval (phone code entry)·revocation; and the "Check again from the list" (목록으로 다시 확인) flow for `configSaveUnknown`.
- **Incomplete·caution:** No limit on wrong approval-key code entries (only the same user on the PC can send them, and only a request rate limit applies). No config-change event in the audit record. The profile log list is included only as far as it fits within the 4 KiB request. The host key flow has not been run against a real SSH server (S5-2).

### Decisions after S5-1 review (2026-12-03)
No serious problems were found in the review. The seal, root, migration, and constant-time code comparison had no issues.

**Included in S5-2 (because they modify the same files):**
- Allow approving or deleting pending host keys that are not yet saved.
- Pending host key storage uses a separate small storage slot. For the same endpoint, only the latest value is kept and the previous one is overwritten. That way, a server that changes its key often cannot block pairing approval or PC settings changes.
- Enrollment checks that the session's device and the requesting device are the same, and limits the count per device. `device_active` is also checked each time a challenge is verified.
- PC-side configuration changes are allowed even during an emergency block, because it is a local channel the owner writes directly on the PC. All phone-side operations are blocked.

**To fix all at once after S5-2:**
- Key file path: check junctions and hard links in parent paths, and reject UNC paths.
- Key file: reject data appended after PEM, and set an upper bound on bcrypt rounds.
- Pending approval keys: limit the number of wrong entries and set a time-to-live (TTL).
- When revocation and approval proceed at the same time, re-check device state inside the same lock as the commit. Clean up stale rows on load.
- A `ProfileUpdate` that only narrows scope is handled as tightening. Make sure no key_id is left that an inactive profile still points to.
- `text_ok` rejects Cf characters and bidirectional (bidi) control characters.
- Add missing tests.
- Document in the docs that the registration proof (PoP) is replayable by design.

## S5-2 implementation result (2026-12-03, implementation agent report, before independent review)
The phone-side SSH·DB rooms were connected to the daemon. Protocol-confirmed items are in `docs/PROTOCOL.md` §10.8.
- **Structure:** `Live` in `crates/bridge-daemon/src/rooms/live.rs` (`BridgeState.live`) handles the room commands of the WS. Each room has a `LiveSession` (lifecycle `RemoteSession`, `CommandBook`, challenge purpose, secret attempts, connection `Arc<Conn>`) inside `RoomsState` (same mutex). The session task owns the connection itself, and the command task borrows it via `Arc`. It does not await while holding the mutex. Events are sent via a per-device `Outbox` (a queue per WS), and only sent outside the rooms mutex. A 1-second ticker enforces session timers (10-minute idle · 60-minute absolute · 2-minute reattach · 2-minute preparation stage), command expiry, dropped connections, and emergency blocks.
- **Connection approval (§3.7):** Owner decision D1 reduced only command approval, so connections still send `secret.request` only after `ssh.connect`/`db.connect` is signed, as designed. So the phone must have its approval key enrolled and approved on the PC before connecting.
- **Revocation·emergency block:** `RoomsState::stop_sessions` only sends signals inside the mutex without await (`LiveSession::stop`: end lifecycle, running command → `unknown`, waiting command → `cancelled`, exec signal·DB cancel, discard waiting secrets, cancel session token). The session task closes the connection and sends `session.ended`. Shutdown also closes all sessions.
- **Storage slots:** Phone-side storage (room creation, audit, approval key enrollment) uses `Work::Remote` (8 slots); pending host key storage uses `Work::HostKeySave` (1 slot, merged into one save). So it does not split slots from PC changes and pairing approval (`MAX_NORMAL`). A pending host key for one endpoint changes at most once per 60 seconds. For keys held only in memory, no disk deletion is planned on approval or forget (S5-1 review #1·#2).
- **Audit (storage changes):** Added `configChanged`, `roomCreated`, `remoteConnect`, `remoteCommand`, `remoteDenied` to `AuditEvent`, plus an optional `detail` field (printable ASCII up to 512 B, only IDs and fixed words). Old records are still readable. `remoteCommand` is written **before** execution, and if writing fails, nothing is executed. The original command, SQL, its digest, and output are not recorded; only the name of an allowlisted shell command (`ls`) is recorded. PC config changes and room creation write audit records in the same commit. The admin protocol v1 has no new names, so the unrecognized `Label` names (`remoteCommand` etc.) are sent.
- **PostgreSQL:** rustc cannot prove that the `bridge-remote` PostgreSQL adapter future is `Send` inside a spawned task ("implementation of `Send` is not general enough", holding a borrowed parameter trait object across an await). So the daemon connects and executes on a dedicated thread (single-threaded runtime) per PostgreSQL session, and only exchanges jobs·results·cancel handles (`PgWorker`). The MySQL connection·metadata futures were resolved by boxing them as `dyn Future + Send` on a named lifetime. **If fixed on the adapter side, this workaround can be removed (passed to the bridge-remote owner).**
- **Incomplete·caution:** keyboard-interactive·Oracle connection, real-time log subscription, `room.delete`·`log.stop`, and `stream.gap` (missing output on reattach) are not yet done (of these, real-time log·`log.stop`·`stream.gap` are covered in "Real-time log reflection (2026-12-03)" below). Frame buffer zeroize only works when the buffer is held only by us (it cannot be cleared if shared with the tungstenite read buffer). tungstenite logs entire frames at TRACE, so if the daemon log level (fixed at INFO) is raised, `secret.submit` will be logged. Not tested against real OpenSSH·MySQL·PostgreSQL servers (only fake test servers).

## S5-1·S5-2 follow-up fixes (2026-12-03, implementation agent report, before independent review)
- **Make sure no frames are left in logs:** The daemon log settings are in `crates/bridge-daemon/src/logging.rs`. One more per-target cap filter is placed after the level filter. `tungstenite` and `tokio_tungstenite` are turned off (`off`), and `rustls`·`tokio_rustls`·`h2`·`hyper`·`hyper_util`·`axum`·`tower`·`russh`·`russh_sftp`·`russh_cryptovec`·`mysql_async`·`tokio_postgres`·`postgres_protocol` keep only up to `warn`. This filter is applied last regardless of level, so even if the level is raised to TRACE or an environment-variable filter is attached later, frames (including `secret.submit`) are not left in the log. Records written through the `log` crate also pass through the same filter. Test (`tests/log_filter.rs`): at TRACE level, even when a real tungstenite connection sends a `secret.submit` frame, it is not left in the log.
- **PostgreSQL adapter future made `Send`, `PgWorker` removed:** The cause was not the borrowed parameters. rustc could not prove `Send` across all lifetimes for three futures awaited inside other `async fn`s. The three futures are the driver's `connect_raw_once` and `cancel_query_raw`, and russh's `channel_open_direct_tcpip` (`SshSession::open_tunnel`). These three were boxed as `Pin<Box<dyn Future + Send>>` on named lifetimes (`pg::connect_once`, `pg::cancel_once`, `open_tunnel`). So connect (direct·tunnel), execute, and table listing now run in a spawned task (test `pg_session_runs_inside_a_spawned_task`). The daemon runs PostgreSQL sessions the same way as MySQL, as `Conn::Pg { db: Mutex<Option<PgSession>>, ssh }`, and the per-session thread that was used before has been removed.
- **Exit path check:** The fake-server function `abort` in `db/pg/tests.rs` (which marks the transaction block as failed) was renamed to `fail_block`. The check originally excluded the `.abort()` method call; this time it also excludes the path calls `JoinHandle::abort(&t)` and `AbortHandle::abort(&h)`. Other functions named `abort` (including local functions) are still found.
- **PostgreSQL channel binding set per profile:** PROTOCOL §10.7. It goes into storage records and the digest only when it is not the default. `PgTarget::from_registry` reads the profile value.
- **Key file path:** Accepts only drive-letter paths (`X:\…`) and rejects `..`. UNC, `\?\UNC\`, `\?\X:\`, and `\.\` are also rejected. Every parent folder from the drive root is opened as that folder itself (`FILE_FLAG_OPEN_REPARSE_POINT`), reparse points are rejected, and the file is kept open without `FILE_SHARE_DELETE` until it has been fully read. During that time it cannot be renamed or replaced with a junction. The file's final path (`std::fs::canonicalize`, that is `GetFinalPathNameByHandle`) must equal the input path (case-insensitive). So network drive letters, `subst` drives and 8.3 short names are also rejected. **Hard links are not detected.** The stable standard library cannot read the link count, and it was decided not to add a dependency. A hard link can only point to a file on the same volume that the owner can already read, and its content is checked as usual.
- **SSH key file:** The file must be exactly one OpenSSH PEM block. Only line breaks and spaces are allowed before and after it; data appended after the block is rejected with `KeyInvalid`. bcrypt rounds accept only 1..=200 (`MAX_BCRYPT_ROUNDS`, raised from 64 after review). The `ssh-keygen` default is 16, and `-a 100` is also accepted. A key above 200 is rejected on import as an unsupported key, so it must be re-encrypted with `ssh-keygen -p -a 200` or lower. If an already-stored key does not meet this rule, it is not read at startup, and profiles that use that key are not used either.
- **Pending approval keys:** Expire after 24 hours (`PENDING_APPROVAL_TTL`). They are removed from memory on load, when the PC views the list, and before every change. Rows on disk are deleted with `RoomsOp::Purge` in the next change commit. `Purge` does not fail when the row is absent, so it may be re-planned after a write whose result is unknown. Approval key rows of revoked or unknown devices are also cleaned up on load in the same way. The 5-attempt limit on wrong codes is unchanged.
- **Revocation and approval proceeding at the same time:** Already blocked. Inside the commit that writes approval keys, storage re-checks whether the device is active (`save_rooms`·`save_rooms_audited`), and the revocation commit deletes that device's key in the same commit. Memory application (`RoomsState::apply`) re-checks the registry inside the rooms mutex. The registry changes before `device_cut`. The test `an_approval_racing_a_revocation_never_brings_the_key_back` confirms this.
- **Narrowing-only `ProfileUpdate`:** If only turning on read-only, removing the log, or reverting channel binding to `required` changes, and the rest (target, auth, TLS, dialect) is the same, it is handled as tightening. It is applied to memory even if the write result is unknown. `strict` is a room setting, so it is not part of profile changes.
- **SSH key deletion and dangling key_id:** A key pointed to by an inactive profile also cannot be deleted (`KeyInUse`). Profiles cannot be deleted, so that key remains. On load, if a profile (active or inactive) points to a key that does not exist, that profile is not used.
- **Invisible characters:** The storage `text_ok` on write rejects all `Cf` characters (bidi control characters, zero-width characters, soft hyphen, BOM, tag characters, etc.), U+034F, and U+2028/2029. On read it uses the old rule (`text_loadable`). Old records never prevent the storage from opening, and the daemon re-checks the values. The CLI shows log paths and PC file paths with `U+XXXX` substitutions (`admin_view::text::safe_name`).
- **Registration proof (PoP) is replayable by design:** The signing input is `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spki)` and has no server nonce. If the same key is sent again over the same device's TLS session, that key is registered as pending again and a new code is produced. Even so, this cannot register a different key or obtain approval state. Approval requires the PC owner to enter the 6-digit code shown on the phone screen. That code is computed from a nonce that Bridge creates after receiving the key. The device check (session device = requesting device) and a per-device count limit (3 times per 10 minutes) limit the number of replays.

## S5-2 security review fixes (2026-12-03, implementation agent report, before independent review)
Protocol-confirmed items are in `docs/PROTOCOL.md` §10.9.
- **Session leak (confirmed):** `room.connect` only overwrote a session that had closed itself (idle, absolute, or preparation timeout). That session's task waited forever on the `stop` token, holding the SSH/DB connection, and it was also excluded from the cap. Now `connect` `stop`s the remaining session (for the reason it ended originally) before inserting the new one, and `LiveSession`'s `Drop` cancels the token (so the task closes the connection however it leaves the map).
- **Race:** `connect` checks `device_active`, emergency block, and `RoomsState::closed` (set by `shutdown_sessions`) inside the same rooms critical section where the session is inserted. Lock order is rooms → registry/connection state (no reverse direction; this is the order `RoomsState::plan` already used). The ticker also closes sessions whose owning device has become inactive.
- **Limits:** 10 authentication attempts per device per hour (separate from the overall 30), 2 lockouts per device block that device entirely, 16 rooms per device, `room.create` 8 times per device per 10 minutes, room frames 100 per device per 10 seconds, `remoteDenied` at most once per 10 seconds per (device, kind) (`more=N`), and up to 16 non-essential audit tasks at once. Command and connection audit use a separate `Work::RemoteAudit` slot (4).
- **DB cancel:** The cancel state in `bridge-remote` was changed to a single mutex. A cancel that arrives when no statement is running stays pending and ends the next statement, when it starts, as `Cancelled` (nothing is sent). When a command ends, the daemon calls `disarm` so it does not carry over to the next statement. If the daemon cannot register a cancel handle (session already closed), it does not start the statement; a `command.cancel` that arrives before the handle is remembered and applied when the handle is created.
- **Secret copies:** The `secret.submit` payload is moved into a `RoomFrame` right after the envelope, and all strings are overwritten with zeros on drop (`into_bytes` + `fill(0)` + `black_box`, without `unsafe`, best effort). `parse_room_command` moves the value into `Zeroizing` before the duplicate-key check. Copies that remain: serde_json's escape temporary buffer, partial values serde creates when envelope parsing fails, the frame buffer shared with the tungstenite read buffer (`wipe_frame` clears only when it is solely owned), and TLS internal buffers.
- **Host key binding:** The SSH host key fingerprint the session verified is bound to the challenge and sent as `approval.challenge.hostKey` (§10.3 vector changed, 409 B). **The phone app's (Kotlin/Swift) signing input must be changed together** (outside this scope).
- **bcrypt rounds upper limit 200:** On this PC (Intel Core i5-11400, release build, `bcrypt-pbkdf` 0.11.0, 48 B output = aes256-ctr key + IV, minimum of 3 runs): 16 rounds 0.116 s, 64 rounds 0.462 s, 100 rounds 0.714 s, 200 rounds 1.432 s. Decryption is done synchronously on a tokio worker by `SshConnection::authenticate_key`, so a 200-rounds key holds one worker for about 1.4 seconds per connection. With the authentication limit (30 per hour overall), the worst case is about 43 seconds per hour. **Remaining work:** move decryption to `spawn_blocking` in `bridge-remote`.
- **Other:** `Clean::keep` removes all `Cf` characters, U+034F, and U+2028/2029. The session's `uses` removes entries the challenge book no longer knows about. `ROOM_COMMAND_TYPES` exists in `bridge-protocol` only. The test `log_filter::the_production_binary_installs_the_capped_filter` confirms that `main` calls only `logging::init()`, which uses the capped filter.

## Oracle driver review: `oracledb` 26.0.0-beta.6 (2026-12-03, PoC result, before independent review)

**Facts (confirmed on crates.io, the repository, and the source).** crates.io `oracledb`, repository `github.com/oracle/rust-oracledb` (GitHub `oracle` organization, "maintained by Oracle Corporation"). The owners are Anthony Tuininga (python-oracledb maintainer) and Sharad Chandran R. Latest `26.0.0-beta.6` (2026-11-12; no stable release; 27 versions since 2026-06), license `UPL-1.0 OR Apache-2.0`, Rust 1.89+, edition 2024. It replaces the earlier unofficial thin driver (that one has been renamed `oraclemcp-driver-cx`). Instant Client, JVM and Oracle libraries are not needed. **However, there is C code:** it uses `rustls` with default features, so `aws-lc-rs`/`aws-lc-sys` (C, built with `cmake`·`cc` and statically linked) come in. On this PC it was built with MSVC.
- **Blocking (sync) API.** No tokio dependency and no futures. `Connection`·`Config` are `Send + Sync` (confirmed at compile time in the PoC). Internally `Arc<Mutex<Client>>`.
- **The driver opens the socket itself.** `TcpStream::connect(_timeout)` in `client/mod.rs`; the transport is fixed to `std::net::TcpStream` (`LowLevelTransport::{Tcp, Tls}`). There is no API to inject an arbitrary stream (SSH tunnel). Name resolution is also done by the driver. If it receives a **listener redirect** (RAC/SCAN etc.), it connects without checks to the host:port the server returned.
- **TLS:** rustls 0.23, default `aws_lc_rs` provider (or the global default provider if one exists), `with_safe_default_protocol_versions` (TLS 1.2 allowed). Roots are `webpki-roots` (the entire public CA set) **plus** the certificate from a wallet (only the `ewallet.pem` file path). Server name is the host in the address. TLS is used only for `tcps`; `tcp` authenticates in plaintext. Native Network Encryption is not supported (documentation: "use TLS instead"). No OS, Kerberos, token, or external authentication.
- **Authentication verifier:** accepts 12C (PBKDF2-SHA512) and 11G (SHA-1, 0xb152·0x1b25). Other formats such as 10G are rejected with `not_implemented`. The password is sent in AUTH_PASSWORD encrypted with AES-CBC using a combo key (no plaintext transmission).
- **Password:** held in `Config` as `SecretValue` (random XOR masking; Debug shows `SecretValue`). **Not zeroized.** `Config` is `Clone` and is held by `Client` for the connection's lifetime; at each authentication it creates plaintext `Vec<u8>` copies and does not clear them (`get_password_bytes`, PBKDF2 key, combo key, padding buffer).
- **Cancel:** There is no cancel/break API that can be called from another thread. `set_call_timeout` sets socket read/write timeouts, and when time is exceeded it sends an INTERRUPT marker on the same connection to recover (if that fails, the connection is discarded). Because of the `Client` mutex, no other thread can intervene during execution.
- **Other:** If the `RSO_DEBUG_PACKETS` environment variable is set, all packets (plaintext inside TLS, SQL·values·authentication messages) are printed to stdout in hex. It reads `tnsnames.ora` from `TNS_ADMIN`·`ORACLE_HOME`. By default, machine/osuser/program send this PC's name and the OS user to the server via `whoami` (changeable with setters). Autocommit is always off. The part that trusts the packet length (u32) from the server as-is needs review for size limits and fuzzing.

**PoC (`.work/ora`, independent crate, deleted).** A program using connect(`tcps`), `SET TRANSACTION READ ONLY`, bind queries, `set_call_timeout`, and rollback compiled without `--locked` under a new lock and ran (without connecting). **Server connection, TLS verification, authentication, and cancel behavior are not verified** (no Oracle server). Dependencies: 116 in the lock (excluding the PoC), 57 in the normal tree actually built (65 including build). Names not in the workspace `Cargo.lock` are six: `oracledb`, `aws-lc-rs`, `aws-lc-sys`, `cmake`, `dunce`, `fs_extra`. The new crypto/TLS family is **`aws-lc-rs`·`aws-lc-sys`** (the rest — `aes`·`cbc`·`md-5`·`sha1`·`pbkdf2`·`pkcs8`/`pkcs5`·`scrypt`·`aes-gcm`·`webpki-roots` — are already present). Versions differ only for: `rustls` 0.23.47 (ours 0.23.46), `sha2` 0.11.3 (0.11.0), `uuid` 1.29.3. `cargo audit --no-fetch` (local DB, commit of 2026-12-02, 1596 advisories): 0 vulnerabilities, 1 warning (`chrono` unmaintained, RUSTSEC-2026-0543; the same version is also in the workspace).

**Differences from the adapter shape (vendoring and patches required).** Like MySQL and PostgreSQL, it can be used only after vendoring into `third_party/oracledb` at an exact version. Required patches:
- (O1) **Stream injection:** an entry point such as `Connection::connect_on_stream(Config, S: Read + Write + Send)`. Our `TunnelStream` is tokio `AsyncRead/AsyncWrite`, so a sync adapter is needed (a dedicated blocking thread + channel, or `SyncIoBridge`). Direct connection also passes the socket we opened to the checked address. **Redirect is refused** (it would leave the tunnel and bypass `is_forbidden_ip`). Remove `tnsnames` and environment variable reading; specify the target with a struct instead of an Easy Connect string.
- (O2) **TLS:** prohibit `tcp` (plaintext); use the rustls `ClientConfig` provided by the caller (TLS 1.3 only, only one profile anchor as root, `tlsServerName` verified, no resumption, `ring` provider). Removing the `webpki-roots` and `aws-lc-rs` defaults (rustls `default-features = false`) also removes the C build dependency.
- (O3) **Password:** keep it in `Zeroizing`, take it out at connection start and clear it right after authentication; zeroize intermediate authentication values (PBKDF2 key, password hash, session key, combo key, padding buffer); remove the password from `Config`; make `Clone` not copy the secret. **Also reject the 11G (SHA-1) verifier** and allow only 12C (`db.auth_unsupported`).
- (O4) **Logs·Debug:** remove the `RSO_DEBUG_PACKETS` path; mask secrets·SQL in `Config` and error Debug output; errors show only the ORA number.
- (O5) **Cancel:** because it is a sync driver, stopping cannot be done by cancelling the future. Either use the existing path, where a deadline is put on the stream read (= call timeout) and INTERRUPT is sent when exceeded, or patch so that an external thread can send a break marker over the same stream. If there is no response → `Unknown` and the session is closed. Since it is not out-of-band on the same connection, a separate control connection (`ALTER SYSTEM KILL SESSION`/`CANCEL SQL`) is not used, because it requires privileges.
- (O6) **Result limits:** packet size limit (based on SDU), 2 MiB budget per cell·row, LOBs size only (no body fetch), `NUMBER` as string.
- (O7) **Send future:** because the driver is sync, wrap it in `spawn_blocking` (a dedicated thread per session) and exchange only jobs·results·cancel handles. The adapter's public API can stay as `Send` futures, as now.
- (O8) **Read-only:** Oracle generally has no session-level setting like PostgreSQL's `default_transaction_read_only` (the session read-only feature in 23ai and later is unverified). So, as with MySQL·PostgreSQL, each statement is wrapped as `SET TRANSACTION READ ONLY` → statement → `ROLLBACK` (always rollback, since it is read-only). `SET TRANSACTION` must be the first statement of a transaction and ends with COMMIT/ROLLBACK/DDL (implicit commit), so on read-only profiles the adapter **rejects PL/SQL blocks, DDL, and transaction control before sending** (it also checks the driver parser's `is_plsql`/`is_ddl`). Functions with `PRAGMA AUTONOMOUS_TRANSACTION` escape this wrapping, so an account with only SELECT privilege is required. Right after connecting and after every statement, `SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'/'SESSION_USER')` is compared against fixed values. The time limit is the call timeout + the account's resource profile.

**Classifier.** The Oracle rules in `classify_sql.rs` already require approval for `BEGIN`·`DECLARE`·`CALL`·`EXEC[UTE]`·`WITH` (inline `WITH FUNCTION`)·`EXPLAIN PLAN`·`SET`·`COMMIT`·`ROLLBACK`. To add: (1) on read-only profiles, PL/SQL blocks·`CALL`·statements containing `EXECUTE IMMEDIATE`·DDL·`ALTER SESSION`·transaction control are **rejected**, not made approval targets (even with approval, a `COMMIT` inside a block can end the read-only transaction and write, same as the PostgreSQL `DO`·`CALL` rejection). (2) On write profiles, keep approval required. (3) Trailing `/`·`;` must be removed before sending to the driver (OCI rejects SQL with a trailing `;` with ORA-00933/00911, while PL/SQL needs `;`). (4) If the driver parser's and our classifier's judgment of statement kind differ, fail closed.

**Risks of the beta driver.** The API may change between versions (pinned exactly to `=26.0.0-beta.6`). There is a security notice procedure (SECURITY.md), but no external audit history. The server response parser (packet length, TTC messages) is new code. The patch scope is large (O1–O6), so rebasing costs are high at every version upgrade. Being a sync API, it does not fit the tokio session model.

**Recommendation.** Options:
- **A (recommended): vendoring + patches (O1–O6).** Keeps the pure Rust condition and meets the same security standard as the other adapters. Cost is about 600–900 lines of patches and a blocking-thread bridge. After obtaining a real Oracle server (19c/23ai, TCPS, account with a 12C verifier), first run connection·cancel·limit tests.
- B: use without patches. **Not recommended**, because it cannot tunnel (the driver connects directly), passwords remain in memory, it trusts public CAs, and it has the packet dump environment variable.
- C: Java JDBC thin (the owner's question option). Requires a JVM, which conflicts with the already-decided pure Rust condition. Only if A's PoC fails on a real server.
- D: defer Oracle. Even if A starts after MySQL·PostgreSQL finish real-server testing, nothing in the design is blocked.

## Mobile security review fixes (2026-12-03, implementation agent report, before independent review)

Target: `apps/mobile` Dart, `apps/mobile/ios/Runner/Security` Swift. Android (`android/`) was not touched because it is S7. Swift was not compiled (**unverified (Mac build required)**).

### Decision: background lock (per the owner's standing instruction "adopt the recommended option", decided by the main agent)

- When the app goes to background (`hidden`·`paused`·`detached`), the rooms lock at once (`RoomRepository.lock`: everything below about declining and clearing applies immediately). **Device authentication has a 30-minute grace (owner decision 2026-12-27, `AppLock.grace`):** the screen lock (`AppLock`) comes on only when the app comes back after 30 minutes or more in the background (or if the clock went backwards); back sooner, the rooms are unlocked again without asking for authentication. Anything the lock already declined stays declined (an approval sheet whose request is no longer waiting closes itself). `inactive` (OS prompts·app switcher) only obscures the screen.
- While locked, these are rejected: `input.submit`, approval signing, `secret.submit`, `room.create`·`room.delete`, `room.connect`, `session.keepalive`, `approvalKey.enroll`. Actions that reduce exposure (cancel, disconnect, decline) are still sent. Unanswered approvals are declined when locking (commands → `command.cancel`, connections → `room.disconnect`), and an approval being signed is invalidated so that it is not sent even when signing finishes. Connection approvals arriving while locked lead to disconnect; command approvals are ignored (they expire after 30 seconds on Bridge).
- Cleared on lock: results·output·logs, original text of unfinished commands (`CommandEntry.text`), notice details (`NoticeEntry.detail`), approval key enrollment code (enrollment must be redone), room input box, `unsupportedSuggestions`·`dbDone`·`gaps`, original text of answered command approvals, and clipboard items this app put there. Output·rows·lists·logs arriving while locked are discarded and only the count is kept (on screen: "N results received while locked" (잠긴 동안 받은 결과 N건)).
- **The Bridge session is not disconnected.** Bridge's idle-10-minute and reattach-2-minute rules apply as is (noted in the lock screen text). If the WS disconnects and reconnects, reattach (`room.attach`) is also done while locked (it is not a new session, and it does not extend idle).
- Unlocking uses OS device owner authentication: channel `appLock.authenticate {reason}` → `{ok}` or an error code (contract document §7). iOS is implemented this time in Swift (`LAContext` `.deviceOwnerAuthentication`, a new context each time). **Android is S7:** until then, only when Android reports `notImplemented` does the lock screen show the "Device authentication not implemented (S7)" (기기 인증 미구현 (S7)) warning and the "Open without authentication (temporary before S7)" (인증 없이 열기 (S7 전 임시)) button to open. Other errors, refusals, and cancellations keep the lock. If the app goes back to background during authentication, that result does not unlock.

### Handling by item

| # | Handling |
|---|---|
| M1 | Single name list `lib/security/channel_methods.dart`. `privacy.setSecure{enabled}` (both platforms), `privacy.setSnapshotBlur{enabled}` (iOS). Changed Swift's `screen.setSecure{secure}`. Missing or failed implementations are recorded in `PrivacyChannel.missing`, and the room screen warns. Tests compare the Dart calls against the list and the Swift and Kotlin `case`s |
| M2 | Decision above |
| M3 | Approval sheet: all values shown by the "reveal" rule (보이게 하기) (contract document §3); original text with line breaks; instead of lazily generated lists, a batch at once; after batch confirmation, the approve button enables after a 1-second hold; if longer than the screen, "More below" (아래에 더 있음) is shown. The sheet opens only when the "View approval request" (승인 요청 보기) banner is pressed. The iOS prompt follows the same rule |
| L1 | Terminal and path copy unified into one `SensitiveClipboard`. iOS `.localOnly` + 60-second expiry; on lock, only its own items are cleared. Paths are copied with control characters and line breaks removed. Android uses the regular clipboard until S7 (contract document §7) |
| L2 | `int`/`dec` cell format check (integer, decimal·exponent, `NaN`·`±Infinity`, up to 1,024 characters). Screen cleanup rules made the same as the Bridge §10.9 list (removed). Only the approval screen is not cleared, but is made visible |
| L3 | Display lines truncated at 4,096 characters with "[line truncated] ([줄 잘림])". SFTP list·row detail·column selection are lazily generated, and tables show up to 40 columns at once. Logs: 4 MiB total for the storage, 5,000 lines per room; room records roughly 8 MiB (when exceeded, the oldest finished entries are dropped first); 32 gap intervals per command (the rest are counted only) |
| L4 | When clearing, the secret input box replaces its controller with a new one to discard the Flutter undo history (there is no setting to turn it off). The command input box uses `autocorrect:false`, `enableIMEPersonalizedLearning:false` |
| L5 | In the same connection attempt, a `secret.request` arriving after all fields of the first request have been sent (`authenticating`) is also accepted. It is discarded if it asks again for fields already sent, if there is an unanswered request, if it exceeds 4 per attempt, or if this phone did not approve (sign) the connection. Note: Bridge currently sends the two secrets of an SSH-tunneled DB in one request (§10.8 `connect_fields`); this fix is defense so that split sending is also acceptable |
| L6 | Rejects JSON `null` in §10 payloads (§10.5 "omit"; Rust uses `skip_serializing_if` throughout). The §3 envelope still allows `null`. If envelope `sessionId` differs from the payload, `proto.invalid`. A challenge is accepted only if the room's sessionId, generation (which this phone must learn first from `connection.state`), target, profileId, and kind all match |
| L7 | Swift checks `expiresAt` (with 30-second clock skew allowed) before the prompt and checks again just before signing (`approval.expired`). If the prompt is cut off, "(see the full content on the app screen)" ((전체 내용은 앱 화면에서 확인)) is shown |
| L8 | `profile.list` has a 10-second time limit (`timeout`). If an `error` without a request ID arrives, the waiting `profile.list` ends with that code |
| L9 | Swift `credential.list` (`[{bridgeId, deviceId}]` only). Dart `AppModel.restoreFromNative` restores at startup (the name is "first 8 characters of bridge ID" (브릿지 ID 앞 8자)). Android is S7, and until then the list is empty. **Remaining gap:** iOS Keychain items remain even after the app is deleted, and come back when reinstalled (see iOS note §3.4 below) |
| M4 | Corrected the Swift TLS comments: CertificateVerify (proof of key possession) cannot be checked by this code, and the Finished, client certificate, and (WS) upgrade request are already sent before `.ready`. Noted that `verifyEstablished` is not an independent check, and added a check of the TLS 1.3 cipher suites (0x1301–0x1303). Marked items 3·4·5·7 of iOS note §2.2 as release-blocking |
| Other | Added `NSLocalNetworkUsageDescription` (Korean text) to `Info.plist`; the Face ID prompt text now includes unlock |

### Tests (quick core tests only)

- New tests: `test/session/room_lock_test.dart` (input and actions rejected while locked, secret submit rejected, locking does not sign, everything to clear is cleared and results arriving while locked are discarded), `test/ui/security_review_ui_test.dart` (unlock calls `appLock.authenticate`, and on failure the lock stays; no iOS fallback; showing hidden characters; approve disabled before the hold; "more below" display; secret input undo history; command input IME setting; clipboard), `test/security/channel_methods_test.dart` (M1), `test/session/app_model_test.dart` (L9), `room_repository_test.dart` (L5 two requests, L6 wrong session·generation·profile·kind·target, envelope sessionId, L8, log byte limit), `rooms_test.dart` (null rejected, numeric cells, envelope sessionId).
- Confirm each test fails on deliberately broken copies: unlock without authentication, deleting hidden characters, approve before the hold, accepting the second secret request, accepting a challenge from another generation.
- Swift XCTest added (`ApprovalSigningInputTests`): reveal rule vectors, no clearing, prompt truncation display, expiry check. Needs to run on a Mac.

### Handed to S7

- Kotlin: `privacy.setSecure` (`FLAG_SECURE`), `appLock.authenticate` (BiometricPrompt `BIOMETRIC_STRONG or DEVICE_CREDENTIAL`, new each time), `clipboard.copySensitive` (`ClipDescription.EXTRA_IS_SENSITIVE`, the app clears on expiry)·`clipboard.clearOwn`, `credential.list`, `approvalKey.*` (already planned), and the reveal rule plus `expiresAt` check for approval prompts. After adding them, remove the names from `ChannelMethods.androidPendingS7` and confirm that `channel_methods_test` passes.
- **S7 implementation (2026-12-03, before independent review):** All of the above methods were added, and `androidPendingS7` is now empty. The "Open without authentication (temporary before S7)" path on the lock screen was removed. Key parameters, API 29 behavior, always-on `FLAG_SECURE`, the clipboard "own items only" rule, and remaining gaps are in contract document §8. Keystore, BiometricPrompt, clipboard and `FLAG_SECURE` cannot be verified by JVM tests, so real-device confirmation is needed.

**Implementation (2026-12-03, option A, before independent review).** Vendored 26.0.0-beta.6 into `third_party/oracledb` (checksum `0381…a9fe`, same as the crates.io index) and patched O1–O8 (`third_party/oracledb/AGETTALK_PATCHES.md`). rustls uses only ring, so `aws-lc-rs`·`aws-lc-sys`·`cmake`·`dunce`·`fs_extra` do not enter the lock. The `webpki-roots`·`pkcs8`·`whoami`·`sha1` dependencies were also removed. No new crates were downloaded (only `oracledb` itself was added to the lock). The adapter is `db::oracle` in `bridge-remote` (`OraTarget`·`OraConnector`·`OraSession`; result cells are the same `PgCell` as PostgreSQL), and the daemon `live.rs` connects `DbDialect::Oracle`.
- **Profile:** Uses no new fields; the DB name is used as the Oracle **service name**. After review fixes, only Oracle profiles allow English letters, digits, `_`, `.`, `$`, `#`, `-` (the characters the driver's `connect_on_stream` accepts, e.g. `pdb1.example.com`); other dialects remain English letters, digits, `_` (see review fix 8 below).
- **Cancel:** Uses the driver's existing call-timeout path. When our stream (`BridgeStream`) ends a read during a statement as `TimedOut` due to the query timeout or `DbCancel`, the driver sends an INTERRUPT marker on the same connection and resets (within the cancel grace period). If there is no response, `Unknown` and the session ends. A cancel before start sends nothing and gives `Cancelled`.
- **Read-only:** Each statement is `SET TRANSACTION READ ONLY` → statement → `ROLLBACK`. Write profiles: statement → `COMMIT` if successful, otherwise `ROLLBACK`. The rejection list and statement-kind comparison are in PROTOCOL §10.6. The classifier (`classify_sql.rs`) was not changed (rejections are done in the adapter, as with PostgreSQL's `DO`·`CALL` rejection).
- **Unverified (no server):** TLS 1.3 with a real Oracle listener, 12C authentication success (the fake server does not check the proof), query result decoding, LOB locators, TLS renegotiation, actual break/reset timing, and whether 19c supports TLS 1.3.

### Oracle security review fixes (2026-12-03, implementation agent report, before independent review)

Each review point was checked against the code first, and all were real problems (for `set_program` etc. in item 7, checks already existed, but quotes and `;` got through, so they were narrowed further).

1. **Read-only bypass (high):** `sql.rs` allows **only queries** on read-only profiles (`Kind::Query`: the first letter after removing comments is an English letter; no `WITH FUNCTION`/`PROCEDURE`). Labels such as `<<x>> BEGIN ...`, `ADMINISTER KEY MANAGEMENT`, `ASSOCIATE STATISTICS`, and other "miscellaneous" items are all rejected. Only one terminator is removed; if another `;` or `/` line remains, it is rejected on all profiles (`END;;`). The daemon classifier (`classify_oracle`) is automatic only when the first word is `SELECT`, so label blocks were already approval targets (test added).
2. **Deadline extension (DoS):** In `Watch` in `bridge.rs`, removed the idle deadline that was extended on every read. Every driver call is armed with an **absolute deadline**: connection uses the connect timeout, statements use the query timeout, and `COMMIT`/`ROLLBACK`, fixed-value checks, and logoff use `check_limit` (minimum 5 seconds). The reset grace is given only once. A statement's `DbCancel`, if nothing has been stopped yet, also stops that statement's transaction end and fixed-value check. Reads that are not armed fail immediately. Logoff in `close()` and `Shared::drop` also uses the same absolute deadline.
3. **PBKDF2 upper bound:** VGEN 1..=100,000, SDER 1..=10,000 (0 rejected).
4. **Server data panic:** Changed `FromBuf` to `Result` and validated `NUMBER` (empty value, mantissa of 21 bytes or more, out-of-range bytes, more than 40 digits), dates, interval, float, bool, integer, and object `BINARY_INTEGER`. Short LOB locators are read with `get`; `Lob::drop` uses `try_lock`, so it does not block or panic (a second panic during unwind would abort). In a deliberately broken test, one more abort path outside the review list was found: `Statement::drop` did `lock().unwrap()` on a poisoned client, so a driver panic led to a daemon abort. Changed so that only `try_lock` is used during unwind and failures are ignored; `ConnImpl::drop` does not perform logoff (network·response parsing) during unwind. `todo!()` in `error_info.rs`·`execute.rs` changed to errors. There is no `panic = "abort"` setting in the workspace (unwind), and `bridge-remote` raises `compile_error!` under `cfg(panic = "abort")`. **Later option:** isolate the driver as a child process (this contains aborts, hangs, and memory blow-ups).
5. **Timeout in the middle of a packet:** `transport.rs` records `last_packet_bytes` only when it returns a packet. Before, it read only the header and recorded it, so a reset after an interruption could shift the buffer wrongly or panic out of range.
6. **Interrupted DDL/PL/SQL:** Queries·DML → `Cancelled`/`TimedOut` (reverted by rollback); PL/SQL·DDL·other → `Unknown`.
7. **Other:** `AUTH_PID` fixed value `1`. `Config::set_program/set_machine/set_osuser` (not used) accept only English letters, digits, `.`, `_`, `-`, 1–64 bytes. `Shared::drop` performs logoff on a dedicated thread instead of `spawn_blocking` (during runtime shutdown, `spawn_blocking` drops the closure on the worker that called it), and catches panics on that thread. The fixed-value check is only a tripwire (it looks only at state after a statement), and `AUTH_SVR_RESPONSE` is not checked (server authentication is TLS).
8. **Service name with dots:** The `bridge-rooms` profile check additionally allows `.`, `$`, `#`, `-` for Oracle only. The admin protocol's `DbName` (`bridge-admin`) was also widened to accept the same characters (per-dialect rules are checked by the daemon with `bridge-rooms`). The digest function is unchanged, so existing digests do not change. `bridge-storage` uses plain text rules, so nothing needed changing.
9. **Tests:** listed below. Responses over 16 MiB were not tested, because the driver's secondary copy makes them too slow in debug builds. For fixed-value mismatch, the fake server could not answer queries, so the function that reads fixed values was swapped for a test one to verify.

Tests: `cargo test -p oracledb --lib` (5 tests: NUMBER·dates·interval·short locator·`Lob::drop` while holding the client·`Statement::drop` during unwind with a poisoned client), `bridge-remote` `db::oracle` (descriptor injection, other CA·names, redirect with length 0, PBKDF2 bounds, mid-packet cancel, slow-drip rollback·commit cancel·`close()`, fixed-value mismatch, SDU-exceeding packet, interrupted state), `bridge-rooms` (Oracle service name, label block classification), `bridge-admin` (`DbName`).

## Real-time log reflection (2026-12-03)

- **Implementation:** `bridge-remote::follow` (`LogFollower`, `FollowIo`; the SFTP implementation is `sftp::SftpLogIo`, and `SftpClient::follow_log` opens only registered paths, otherwise sends nothing to the server), daemon `rooms/live.rs` (`start_follow`·`follow_task`·`log_stop`; a session's `Follow` is a child token of the session token), and the outbox's stream-gap recording (`Outbox::send_stream`). Rules are in PROTOCOL §10.10.
- **Wire changes:** `log.batch` gets `requestId` (fixes the problem where the tail card stayed "waiting" (대기)), `stream.gap` gets `subscriptionId?` and `droppedBytes`, and a new event `log.state` is added.
- **Phone:** `rooms.dart` strict decode (`LogStatePayload`; `stream.gap` has exactly one of `requestId` or `subscriptionId`), `RoomRepository.stopLog`, `RoomView.follow` (`LogFollowView`) and `logGaps`, and the log panel's subscription state, stop button, and gap intervals. Display pause (screen only) and subscription stop (`log.stop`) remain distinct, as before.
- **Remaining:** SFTP v3 has no inode, so rotation detection is best effort (a new file with the same size, mtime, owner, and permissions is not known until it grows). Not tested against the real OpenSSH sftp-server (only fake servers and mocks). A subscription starts at the current end, without earlier content.

### Real-time log review fixes (2026-12-03, implementation agent report, before independent review)

Each point was checked against the code first, and all were real problems. Rules are in PROTOCOL §10.10.

1. **Gap bound to device (F1):** A gap from a closed WebSocket, a gap that could not be sent and was returned, and whole-device losses are handed to the newest WebSocket if the device still has one (`OutboxState::target`). The device record (`device_gaps`) is used only when no WebSocket exists at all. Gap sending (`flush_now`·`flush_wait`) returns unsent gaps even if cancelled (`Unsent`).
2. **Long line (F2):** `follow` splits into pieces of 16 KiB or less (no bytes discarded), and each piece is `LogLine{cut, cont}`. A line cut at the daemon limit has `cut` and `cutBytes`. Wire: `log.batch` gets `cut?`·`cont?` (number arrays)·`cutBytes?`. The phone shows `…[cut]` (…[잘림]) and `[continued]…` ([이어짐]…), with a note of the cut bytes.
3. **Recovery (F3):** Skipping (`Skipped`) is recorded through the gap path (`Outbox::send_gap`) so it is not lost. `room.state` gets `follow?` (in progress, or the last ended state and its reason in that session). The phone corrects the subscription state from the `room.list`·`room.attach` replies (no restart). Commands stay `unknown` as they are (no resend).
4. **Sending after stop (F4):** Before each follow send, the stop token is checked, and waiting is also interruptible with `select!`. When stopped, lines read at that check are not sent either, and SFTP is released immediately.
5. **Rotation storm (F5):** More than 5 rotations in 1 minute → `log.state{stopped, rotation_limit}`. A reopen failure → `failed`. In either case, the lines from that check are sent first.
6. **Paused new-line count (F6):** Counted with the cumulative `RoomView.logLinesReceived` (it increases even when the buffer is full).
- **Remaining:** `room.state.follow` also appears in `room.list` for other devices that can view the room (IDs only; stop is only for the owning device). Each line piece is sanitized separately (escape removal), so an escape spanning a piece boundary may show its trailing characters (control characters are not sent out).

## PC management GUI SSH·DB screens (2026-12-03, implementation agent report, before independent review)
The "After A30 slice 4·5" column in §7 was moved to the GUI. Details are in `admin-gui.md` §3.9.
- **Screens:** Connection profiles (list·registration for SSH and four DB dialects·edit·deactivation), SSH keys (import from a PC path·delete), host keys (pending·trust, full fingerprint, trust·forget), approval keys (pending·approve, per device, 24-hour expiry display, approve·revoke by code), rooms (list·delete). The admin protocol was not changed.
- **Confirmation:** Same as the CLI (`yes`, `if-offered` when relaxing, full ID, `호스트:포트` (`host:port`), 6-digit code + `yes`). Only host key trust differs from the CLI's `yes`: it requires entering the last 8 characters of the fingerprint.
- **Validation:** Added `profile::validate_spec` to `bridge-rooms` (a public function that only calls the existing `validate_profile`), and `admin-view` depends on `bridge-rooms`. The rules were not copied. Only two shape rules of the daemon (`profile_input`, and the TLS input of `plan_profile`) are in `admin-view/src/profile_form.rs` with the same content (if the daemon side changes, change them together).
- **Approval code 5-attempt limit:** The daemon's `code_blocked` rejects with `tooMany`. The GUI does not count; on the approval key screen this rejection is shown as "Wrong 5 times, register again from the phone" ("5번 틀림, 휴대폰에서 다시 등록").
- **`safe_name`:** Adds all `Cf` characters and U+034F, so the same range as the storage's `is_invisible_char` is shown as `U+XXXX`.

## Remaining SSH·DB items L2–L4·L9–L14 (2026-12-08, implementation agent report, before independent review)

gap audit 2026-12-04 §L. Wire format is in PROTOCOL.md §10.3·§10.5·§10.6·§10.8·§10.12.

Details decided by the implementation agent (main instruction: "decide the details yourself and report"):

- **L2 keyboard-interactive:** After connection approval, the server's questions are sent each round as `secret.request` (field `kbd-<round>-<number>`; at most 4 rounds and 4 questions per round; question text 256 B). If a tunnel hop is KI and asks for the DB password first, that also counts toward the same attempt limit (4). Information rounds with no questions are passed with an empty answer. The phone accepts the first `secret.request` even in `authenticating` (only when all fields are `kbd-`). Answers are handled the same as other secrets.
- **L3:** `keyFingerprint` is put in LP immediately after `keyId` (empty value = no key). All existing vectors changed (ssh.exec 413 B). They were regenerated with an independent generator (node crypto).
- **L4 (daemon only):** No separate "key deactivation" state was created. Deactivating a profile that uses the key (existing `profileDisable`, which ends the session) allows the key to be deleted. Replacement uses a new file with the same `keyId` (`SshKeyReplace`): the profile digest stays the same, but approval is bound to the L3 fingerprint, so previous approvals cannot be used. The storage format (`SshKeyRecord`) was not changed. The admin protocol, GUI, and CLI were not touched because other work is changing the same files (next slice).
- **L10:** Coarse codes are produced only from server error numbers (`mysql:`·`sqlstate:`·`ora:`). New code `db.timeout`. When a general DB lookup failed on the server, previously no reply was sent; now `error{db.error, detail}` is sent (the phone shows `failed`).
- **L11:** Result audit is best effort (audit before start is the required condition, and a failure of result audit does not change the result).
- **L12:** Phone side only. Timer + on return, check monotonic and wall-clock time. If it cannot be disconnected (offline), it is marked as not to be reattached and left to Bridge's 2-minute reattach rule.
- **L13:** Disk storage would need native storage or a new dependency, so an in-memory favorites list was chosen (it disappears when the app exits; only when the user saves).
- **L14:** Preview 20 rows, SQL indentation. User settings for the main fields are not done.
- **Not done:** L5 (backup tool), L6 (crash dump·memory protection), L7·L8 (sensitive queries·export·sensitive columns).
