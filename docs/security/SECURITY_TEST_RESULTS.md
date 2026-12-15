# Security Test Results

Environment: Windows 11 Pro 10.0.26200 x64, Rust 1.100.1 (MSVC), Flutter 3.47.8, Node 20.18.0. Run date 2026-12-01.
**No security tests were run on platforms other than Windows (macOS, Linux, iOS, Android real devices) → not verified.**

## Summary

| Item | Command | Result |
|---|---|---|
| Full Bridge test | `cargo test --workspace --locked --offline` | **547 passed / 0 failed / 6 ignored.** After the main agent finished stage 4 (recovery decision table, `recover` command, FORGET) and the A29 daemon fix, it re-ran this in a new build folder on D. SHA-256 of the source was the same before and after the run. clippy, fmt and `cargo audit --no-fetch` also passed. The release feature tree does not contain `test-hooks`. After the run, no test folder, real data folder or AGETTALK crash dump was left behind. The `ignored` ones are: 1 helper process, 1 measurement, 3 tests that need symlink permission, and 1 test for the 8.3 short name. According to the implementation agent's record, the 1.5-second forced-exit test was run 10 times alongside other builds and passed every time. In review, a FORGET deletion-order problem (when a damaged slot exists) was found. **This result applies only to the source before that fix** |
| Storage | included in the full test above | **165 passed / 0 failed / 4 ignored.** Connected the rollback record and folder permission checks to the start and save processes. A forced process kill test is not treated as a power-loss test. **The recovery command (stage 4) does not exist yet, so this cannot be used on real data** |
| Management IPC messages and Windows pipe | `cargo test --offline --locked -- --nocapture` in the `bridge-admin` package | **469 passed / 2 skipped / 6 ignored / 0 failed.** After the A29 fix (closed-state consistency, retry on refusal and cancel, shared shutdown criteria table), the main agent re-ran this in a new build folder on D. SHA-256 of the source was the same before and after. clippy, fmt and `cargo audit --no-fetch` also passed. STUCK count is 0. libtest counts skipped tests as passed, so it shows 471. The skipped tests are the `NU` tests that need a remote PC, and the real AppContainer tests, which are not run by default because they create a temporary profile in C. Appendix 6, A26, A27 and A24 finished batch review, and their results were fixed in A29. The IPC server does not exist yet |
| Dependency vulnerabilities | `cargo audit --no-fetch` (whole workspace), `cargo audit` (`bridge-admin`, after A9) | 0 (re-run by the main agent). The whole workspace was checked against vulnerability information downloaded up to the commit at 2026-12-01 11:48 (+0100). Vulnerabilities published after that are not included. The `libsqlite3-sys` path package that we patched directly is **not checked** (SEC-SUPPLY-01) |
| Lint and format | `clippy --all-targets -- -D warnings`, `cargo fmt --check`, `cargo check --release -p bridge-daemon` | All passed on the same source as the full tests above (re-run by the main agent). The release feature tree does not contain `test-hooks`. `bridge-admin` passed after A23 |
| Check that the release dependencies do not contain `test-hooks` | `cargo tree -p bridge-daemon -e normal,build,features` | 0 (re-run by the main agent). No real release file was made |
| Tests that were run with the protection reverted | Protection code deliberately reverted | Each task was run and reported by a subagent. Except for the items listed separately below, the main agent did not re-run them. While cleaning up drive C, **the original logs were deleted** |
| Mobile (Dart) | `flutter analyze` / `flutter test` | **0 issues / 214 passed.** Re-run by the main agent. The current SAS v2 cross vector is `510148`; the previous v1 vector `129782` was discarded |
| Android JVM | `:app:testDebugUnitTest` | 61 passed, excluding 12 integration tests (reported by subagent). Uses a software key and the JDK TLS |
| Kotlin ↔ real Bridge integration | `BridgeInteropTest` | **The 12 tests were run 3 times and all passed; no tests skipped.** The main agent checked the result XML. This result applies only to the Bridge with SHA-256 `830fb1bc…ff2`. The source has changed since then and this file was also deleted, so **it must be run again with the current Bridge.** Does not include Dart, Conscrypt, Keystore or a real phone |
| Homepage | `npm run build`, `npm audit` | Passed at initial implementation / 0 vulnerabilities |

**How to read this:** each result applies only to the source at the time it was run. Results not marked "re-run by the main agent" were reported by subagents. `ignored` and `SKIPPED` are not passes. When a review finding is fixed or repository protection is connected, the tests are run again and recorded.

## Verified in practice (Windows, automated)

| ID | Scenario | Evidence (the request that should fail does fail) |
|---|---|---|
| SEC-AUTH-01 | No client certificate | TLS alert `CertificateRequired` |
| SEC-AUTH-02 | Certificate from another CA or self-signed (same id and serial registered) | `UnknownCA` |
| SEC-AUTH-03 | Server pin mismatch | Client stops before sending the token; token not consumed |
| SEC-AUTH-04 | Self-issued CA or unregistered | `AccessDenied` |
| SEC-AUTH-05 | Expired certificate (at handshake / during connection) | `CertificateExpired` / WS 4401 |
| SEC-REVOKE-01/02 | Revoked device at handshake / active WS or keep-alive | `CertificateRevoked` / 4401 within 3 seconds, 401 |
| SEC-REVOKE-03 | TLS resumption | Always a full handshake; a revoked device cannot come back |
| SEC-PAIR-* | Token reuse, lock after 5 failures, 16 threads consuming at once with only 1 success, 120-second expiry, not registered without PC approval, tampered or key-replaced CSR, client-specified CN/EKU ignored | All refused |
| SEC-PAIR-09 | Pairing listener → service path / the reverse | 404, WS upgrade refused |
| SEC-AUTHZ (principal) | payload deviceId ≠ TLS principal | `auth.principal_mismatch` |
| SEC-PROTO-* | unknown type/field, depth exceeded, size exceeded, clientRequestId duplicated or missing | Refused |
| SEC-APPR-* | reuse, digest change, invalid option, no permission, expiry, generation change, creating pty_detected+verified | Refused; delivery failure → `delivery_unknown`, no resend |
| SEC-UPD-* | tampering, untrusted key, empty operating key list, downgrade/same version, below floor, counter replay, expiry, platform mismatch, http URL, hash/size mismatch | Refused |
| SEC-FILE-01..03 | traversal, absolute/drive/UNC/`\\?\`/ADS/reserved names/trailing dot or space/bidi, directory junction escape | Refused |
| SEC-PROC-01 | argument injection `x&echo INJECTED` (real ConPTY) | Passed as a single argv |
| SEC-PROC-02 | Input after the child process exits | Refused |
| SEC-CONV-01/02 | OSC 52/8/title, 4 MiB OSC, 1 MiB CSI, UTF-8 split one byte at a time, Korean text | Removed or handled normally |
| SEC-NET-01 | Bind to `0.0.0.0`, `::`, LAN address | Refused at both configuration and start (G4 not passed) |

## Not verified / blocked

| Item | Status | Reason |
|---|---|---|
| SEC-FILE-04 file symlink escape (Windows) | **not verified (ignored)** | No permission to create symlinks (developer mode or administrator) |
| Unix safe_path, Unix PTY, Linux/macOS overall | not verified | Not built or run on those platforms |
| Mobile hardware-key mTLS (ADR-0005) | Implemented for Android, **not verified on a real device** / not implemented for iOS | No phone connected, so Keystore, StrongBox and Conscrypt could not be tested. The Android test app was only built, not run |
| SEC-DATA-* encryption of stored data | Partly verified on Windows | Uses SQLCipher, per-record AES-256-GCM and DPAPI. Plaintext search, tampering and forced process termination tests passed. Power loss, another account and Windows password reset are not verified; macOS and Linux are not supported (ADR-0004) |
| Backup restore (rollback) detection | Partly verified on Windows | If the DB and anchor, or the whole data folder, is rolled back, startup is refused before the network is opened. If HKCU is also rolled back to the same point in time, **it is not detected.** There is no recovery command, and the problems from the 3rd review are being fixed, so **actual use with real data and G4 are blocked.** Whether to accept the limits of a full image or VM restore has not been decided. Power loss, system restore and other accounts are not verified |
| Data folder permission check | Partly verified on Windows | At startup, unsafe folder and registry permissions are refused. A second Windows account and some drives are not verified |
| SEC-IPC-01 management IPC | Server not implemented | Only the messages and the Windows pipe part were tested. Other accounts, SMB from other PCs, RDP, OpenSSH and programs running as administrator are not verified. The `NU` rule that blocks network access was only confirmed to be in the DACL; its actual effect is **not verified**. Malicious code under the same user cannot be stopped |
| AppContainer tests | Past result (reported by subagent) | Changing so they are not run by default, because they create a temporary profile in C. Until they are run again from the pipe source, they are treated only as past results |
| SEC-DOS-* handshake flood, rate limiting | Partial | Only connection count limits and some time limits exist. Service response, body and request time limits, per-IP limits and message rate limits must be solved before G4. No load tests were done |
| SEC-DOS-04 pairing disruption | **Unresolved (G4)** | While the approval information is being saved, a session can be ended by sending a wrong token. This alone cannot register a device or gain permission |
| SEC-EMERG-* | Partial | WS termination, blocking kept after restart, and the block/unblock race were tested. Data already handed to the OS socket cannot be recalled. An unsaved block can be lost on power loss or forced termination. The remote command queue and file transfer do not exist yet |
| SEC-ISO-* isolation escape | Not implemented | ADR-0003 |
| Real external network access | Blocked | G4 not passed; the code refuses external binding |

## Known limits
- To let ConPTY initialize, on Windows we respond with a fixed `ESC[1;1R` only to the first cursor position query within 5 seconds after startup (M4). If ConPTY does not query first, a query from the child process may receive this response.
- safe_path does not detect hard links inside the root.
- The stdin console prints the pairing token to stdout (used in place of the QR display). When redirected, it may remain in a file.
- On Windows, the server key, Device CA, device registration and revocation, and the emergency block are stored encrypted and kept across restarts. If the process stops before saving finishes, changes may be lost. Malicious code under the same user can obtain the key through DPAPI.
- The phone saves a certificate only after the user types the code shown on the PC and it is also approved on the PC. The rule "save only after the code matches" exists **only in Dart**; the flow that uses a real phone with a real Bridge has not been tested.
- Creating a certificate response does not mean the phone received it. If the response is lost, an unusable device can remain for up to 90 days, so it must be revoked on the PC.

## Security review fixes (1st review, 2026-12-01)

Each fix was confirmed with a test that fails when the fix is reverted (revert verification).

| ID | Defect | Fix | Test |
|---|---|---|---|
| M1 | Race between the emergency block and new connection registration → connection survives; the periodic WS re-check did not confirm the block | Block flag moved inside the connection tracker mutex; register-then-authorize; `authorize()` checks the block first | `concurrent_register_never_escapes_emergency_lock` (200 times × 4 threads), `sec_emerg_02` |
| M2 | Unicode lowercasing in the Windows path containment check → junction escape to a sibling directory via a Kelvin sign | Exact comparison of normalized path components; invalid UTF-16 rejected | `exact_containment_comparison`, `kelvin_sign_sibling_junction_rejected` (real junction) |
| M3 | Connection permit released after WS upgrade → unlimited WS | Permit tied to the WS lifetime; 4 WS per device | `sec_dos_ws_01/02` |
| M4 | PTY reader gave a blocking response to every cursor query → deadlock and byte injection | Only the first query within 5 seconds of Windows startup gets a non-blocking response; child process ended in `Drop` | `startup_gate_*`, `drop_kills_child` (the E2E test cannot detect regressions because Windows conhost responds on its own; Unix not verified) |
| L1 | `time` advisory | 0.3.47, MSRV 1.88 | `cargo audit` 0 |
| L2 | Pairing slot occupied by a slow body | Pairing listener request timeout 10 seconds (408) | `sec_pair_dos_01` |
| L3 | accept error busy loop | 100 ms backoff | `accept_errors_back_off` |
| L5 | Device name with bidi or invisible characters → spoofing of the PC approval screen | Common forbidden-character rule (device name and file name) | `device_name_bidi_and_invisible_rejected` |

Not handled (recorded): L4 dedupe capacity (10k/24h) — if it is used up, a device can be blocked, so it must be redesigned before message input (G3) is turned on.

**Changed later:** the L6 length prefix was added in SAS v2 (ADR-0006). By the user's decision, **all emoji are rejected in device names and room names**. The emoji rule is not applied to file names.

**Design defect found later:** In SAS v1, a fake Bridge could find a value matching the 6-digit code it wanted within 2.7–4.4 seconds (reproduced 3 times by the main agent). In v2, the hash of the value is sent first and revealed later. A step for typing the PC code into the phone was also added. The 1st and 2nd Rust reviews and the Android review did not find this defect. Therefore **automated tests and AI reviews are not treated as an independent security review.** Before release, a human independent security review is required (RELEASE_CHECKLIST).

## 2nd review fixes (concurrency re-review)

| ID | Defect | Fix | Test |
|---|---|---|---|
| F1 | A half-open WS held a device WS slot and a listener permit forever | 30-second periodic Ping; closed after 60 seconds without receiving anything | `sec_dos_ws_03_idle_half_open_websocket_released` |
| F2 | Race when starting the pairing listener during an emergency block | Block set first, then pairing stopped; re-checked at start; pairing route returns 503; PC approval also refused | `lock_inside_start_pairing_window_refuses_and_closes`, `sec_emerg_03` |

One of the remaining limits at that time has been resolved: the public `pairing().approve()` path, which did not go through the block check, was removed, and the block state is checked again after the registration is saved. The problem of sending only SIGHUP when a PtySession is dropped on Unix (F3) remains; Unix is not verified.

## Later major fixes (2026-12-01)

Unless noted otherwise, "reproduced" below is based on subagent reports. For the scope and limits in detail, see ADR-0004 and ADR-0006 and the two design documents in `docs/design/`.

| Defect | Result | Status |
|---|---|---|
| A release request made earlier could lift an emergency block set later | Reproduced on the earlier code. After the fix, the test re-run by the main agent passes | Confirmed fixed in review |
| Revoking the same device at the same time as a failed save reported it as saved; after a restart the device came back | Reproduced on the earlier code. After the fix, the test re-run by the main agent passes | Confirmed fixed in review |
| A WebSocket that does not read responses could remain after a block | Tested with a real mTLS connection. A timing problem appeared 6 times in 160 runs; after the fix, all 160 passed | Confirmed fixed in review. The actual Windows behavior that caused the problem was not directly confirmed |
| Connecting the rollback record refused every first run | Reproduced with real stored values. Found before connecting, so no effect on the product | Fixed. Must be tested after connecting it to the real startup process |
| Tokio's read-ahead made it possible to check another program's permissions on the pipe | Reproduced that a low-IL frame is allowed. The first fix also failed, so the structure was changed. In 2,000 race tests afterwards, all were blocked | No bypass path found in review. Must be tested again when Windows, mio or Tokio change |
| After a thread that did `bind` ends, all 8 pipe instances cannot be used | Reproduced on Windows 11 26200. Fixed with a dedicated I/O thread | Review found more problems (temporary errors and a stuck thread), fixed in A12. Tokio is no longer used for the server pipe, cleanup work moved to a separate thread, and instances increased to 16. Tests re-run by the main agent passed. A later review found that if one cleanup task hangs, the connection slots shrink; in A18 each slot got its own worker thread. Tests re-run by the main agent passed, and **an independent review is in progress.** A kernel hang itself was not tested |

## Final integration test (2026-12-03)

This is the full test run once after all development was finished. Commands were run one at a time in this order. All cargo commands were run with `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_BUILD_JOBS=1`, and `RUST_TEST_THREADS=2`; the build folder and temp folder were a new folder on D (`.work/full`). The source was not changed. **One test did not pass.**

| Stage | Command | Result |
|---|---|---|
| Rust full test | `cargo test --workspace --locked --offline --all-targets --no-fail-fast` | **1439 passed / 1 failed / 13 ignored** (sum of 24 `test result` lines). The one failure is described below |
| clippy | `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | Passed, 0 warnings |
| fmt | `cargo fmt --all -- --check` | Passed. `third_party` is excluded from the workspace, so it is not included in `--all`. There is no separate config file (rustfmt.toml) |
| Release check | `cargo check --release -p bridge-daemon --locked --offline` | Passed, 0 warnings (compiled only; no release build or run) |
| Dependency vulnerabilities | `cargo audit --no-fetch` | 0 vulnerabilities, 5 accepted warnings: 4 unmaintained (`chrono` RUSTSEC-2026-0543, `zbus_names` -0371, `zvariant` -0370, `zvariant_derive` -0372) and 1 yanked (`pin-project-lite` 0.2.18). Vulnerability information is based on the 1596 entries downloaded to the PC |
| Flutter analysis | `flutter analyze --no-pub` (apps/mobile) | No issues found |
| Flutter test | `flutter test --no-pub` (apps/mobile) | **318 passed / 0 failed** (All tests passed) |
| Android unit test | `./gradlew --offline --no-daemon -Dorg.gradle.workers.max=2 :app:testDebugUnitTest` | BUILD SUCCESSFUL. **145 tests / 0 failures / 0 errors / 12 skipped** across 11 test bundles (aggregated from result XML) |

Rust results by package (passed / failed / ignored):

| Package | Result |
|---|---|
| admin-view | 58 / 0 / 0 |
| agettalk-desktop | 32 / 0 / 0 |
| bridge-admin | lib 223 / 0 / 6, alloc 13, frames 31, locked_versions 3, protocol 131 (all 0 failed, 0 ignored) |
| bridge-admin-cli | lib 13, main 0, pipe 1 (0 failed) |
| bridge-daemon | lib 216, main 50 (ignored 1), log_filter 2, recover_cli 2, rooms_live 7, security 59 (0 failed) |
| bridge-protocol | 26 / 0 / 0 |
| bridge-pty | lib 13, pty_fixture 0, pty_session 9 (0 failed) |
| bridge-remote | 118 / 0 / 1 |
| bridge-rooms | 130 / 0 / 0 |
| bridge-security | 93 / 0 / 1 |
| bridge-storage | **209 / 1 / 4** |

### Failed test

- One test in the `bridge-storage` lib, `store::tests::database_is_sqlcipher_and_needs_its_own_key`, failed. At `crates/bridge-storage/src/store/tests.rs:1686`, `assert_eq!(count(&right).unwrap(), 4)` gave the message left 9, right 4.
- Running only this test again failed with the same value. It reproduces, so it is not a chance failure. It does not look like an environment problem such as memory or file locking.
- Confirmed facts: the test assumes the encrypted DB has 4 tables, but `crates/bridge-storage/src/db.rs` creates 9 tables (audit, device, manifest, state, approval_key, host_key, profile, room, ssh_key). The expected value appears not to have been updated after tables were added, but **this cause is an estimate from reading the code; it was not confirmed by fixing it.** The earlier checks in the same test (cannot be read without the key, cannot be read with the record seal key) passed before the failure point.
- This failure means the full integration test did not pass. It is not recorded as a pass. Production code was not changed.
- **Follow-up (same day):** the cause was an outdated expected value in the test. Schema 3 added 5 room-related tables, so the DB having 9 tables is correct. The production code was left as is, and only the test's expected value was changed from 4 to 9 (table names noted in a comment). After running only this test again, 1 pass was confirmed, and `cargo fmt -p bridge-storage -- --check` also passed. **The whole workspace was not run again.** Therefore the totals above (1439 passed / 1 failed) keep the record of this run as is, and the fixed test is confirmed only by the single re-run.

### ignored tests and reasons (as written in the code)

- bridge-admin (6): `measure_instances` and `measure_threads` are for measurement and must be run separately. `helper_skip`, `helper_squat_on_the_name`, `helper_watchdog`, `helper_worker_panic` are helper processes started by other tests.
- bridge-daemon (1): `exit_tests::child_process` is a helper process started by the real process test.
- bridge-remote (1): `db::oracle::tests::child_connect_with_packet_variable` is run as a child process by `packet_dump_variable_prints_nothing`.
- bridge-security (1): `safe_path::tests::sec_file_04_file_symlink_rejected` requires permission to create symlinks (developer mode or administrator).
- bridge-storage (4): `a_short_name_gives_the_same_directory` requires an 8.3 short name on the volume that holds the test folder. `a_symlinked_lock_file_is_not_followed` and `file_symlinks_are_refused` require file symlink permission. `measure_commits` is for measurement.
- Not forced to run.
- The 12 skipped Android tests are `BridgeInteropTest`. They are optional tests that are enabled only when the real `agettalk-bridge` executable path is given with `-P` (`assumeTrue` in `RealBridge.kt`), so they were skipped.

### Not verified this time

- Tests that connect to a real SSH server and MySQL, MariaDB, PostgreSQL or Oracle servers were not run.
- The iOS Swift code has never been compiled (needs a Mac).
- No real-device tests on Android or iOS. Android was tested only with JVM unit tests.
- The homepage build, signing and release were not done.
- Platforms other than Windows (Unix path checks, Unix PTY, etc.) were again not verified.
- This result is from automated tests and does not replace an independent human security review.

## Final integration test (2026-12-05, macOS·Linux Bridge, `feature/unix-bridge` 3dbfa31)

macOS·Linux development (S0–S11) and review fixes were all committed, and then this was run once. Commands were run one at a time; cargo was run one compile at a time (`-j 1`), using the existing build folder (not a new one). Logs were kept in `.work/final` on D and deleted after this record was written. **One test did not pass in the full Linux run.**

| Stage | Command | Result |
|---|---|---|
| Windows Rust full test | `cargo test --workspace --locked --offline --all-targets --no-fail-fast` (`RUST_TEST_THREADS=2`) | **1522 passed / 0 failed / 13 ignored** (sum of 34 `test result` lines) |
| Windows format, lint and release check | `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check --release -p bridge-daemon` | All passed |
| Dependency vulnerabilities | `cargo audit --no-fetch` | 0 vulnerabilities, 5 accepted warnings (unmaintained 4, yanked 1). Based on information downloaded to the PC |
| Linux full test (Docker) | `scripts/linux-check.sh test --workspace --exclude agettalk-desktop --all-targets --no-fail-fast -- --test-threads=2` | **1153 passed / 1 failed / 10 ignored.** The failure is described below |
| Re-run of the failing group | `scripts/linux-check.sh test -p bridge-storage --lib store::recovery` | 27 passed / 0 failed. The full run was not repeated |
| bridge-os (including ignored) | `... test -p bridge-os -- --include-ignored` | 59 passed / 0 failed |
| Two-account test (uid 1000/1001) | `scripts/linux-check.sh cross-account` | Both the management channel and unlock channel pairs passed |
| Linux start to finish | `scripts/linux-check.sh e2e` | All steps passed |
| Linux lint | `... clippy --workspace --exclude agettalk-desktop --all-targets -- -D warnings` | Passed |
| macOS cross lint | `... clippy --target aarch64-apple-darwin -p bridge-os -p bridge-pty -p bridge-admin --all-targets -- -D warnings` | Passed. **Compile check only, and only these three packages** |
| Linux installer | `scripts/linux-check.sh package`, `pkg-test` (Debian 12 container) | `.deb` and `.tar.gz` created from 3dbfa31; install and removal test passed. Unsigned development build |
| Flutter | `flutter analyze --no-pub`, `flutter test --no-pub` | No issues / **343 passed** |
| Android unit test | `./gradlew --offline --no-daemon :app:testDebugUnitTest` | 156 tests / 0 failures / 12 skipped (`BridgeInteropTest`, optional tests) |

### Failed test

- In the full run, the Linux `bridge-storage` test `store::recovery::tests::what_a_start_refuses_recover_refuses_too` failed once (`tests.rs:591`, `Recovery::inspect` returned `InUse`). Running only the same group again passed.
- Presumed cause: while another test in the same test process creates a helper process (between fork and exec), the child briefly shares the lock file descriptor. **Not confirmed and not fixed.** It remains an intermittent failure.

### Not verified this time

- **macOS has never been run.** `bridge-storage`, `bridge-daemon`, `bridge-admin-cli`, `admin-view`, and the desktop program have never even been compiled for Mac. The owner must run the checklist in `docs/MACOS-ko.md` on a Mac.
- Linux was tested only in a Docker container. Running under systemd, reboot, a real PC, phone pairing and ARM Linux are not verified (checklist in `docs/LINUX-ko.md`).
- Power-loss tests, real SSH and DB servers, iOS compile, real devices, and signing and distribution were not done.
- `SKIPPED` and `ignored` are not passes.

## AI CLI rooms (S6–S12), run date 2026-12-08, HEAD 9cf3959

Windows 11, with a separate target (`target-s12`): this is the confirmed result of running the full test **exactly once** (`--no-fail-fast`). The real Bridge and GUI were not run directly; only what the test harness started was present. **Linux results are to be added to the table below** (a separate agent is running on the same HEAD; this section is left blank).

### History of the previous run (2026-12-07, HEAD 1efadbf)

In the previous run, 4 tests failed. After that, only the tests were fixed without changing product code (commit 9cf3959). The failures and causes at that time were as follows:

1. `bridge::tests::a_newer_record_while_running_stops_all_saving` — in the cleanup step, the test folder was left as "in use by another process" (os error 32), so `unwrap_err()` received `Ok`.
2. `exit_tests::nothing_else_ends_the_process` — the allow list of the source-check test did not know about the `exit` method definition in the new AI room test code.
3. `sec_proto_ws_validation_and_dedupe` — after the AI room feature, the error code of `message.send` changed, but the test expectation was not updated.
4. `no_fixture_uses_the_temp_directory_or_the_old_default` — the source-check test flagged the use of `temp_dir()` in `launch.rs`.

In the same commit, the folder-label review points (expectedDigest, duplicates, and the explanation of the rollback record) were also reflected, and the rollback record cell was described as optional. In this confirmed run, all 4 items above passed.

### Commands and results

| Item | Command | Result |
|---|---|---|
| Fixture build | `cargo build -p bridge-pty --bin agettalk-pty-fixture` | Success |
| Windows Rust full test | `cargo test --workspace --locked --offline --no-fail-fast -j 4` (once, log `.work/tmp/s12-final-win.log`) | **2010 passed / 0 failed / 13 ignored** (including doc tests) |
| clippy | `cargo clippy --workspace --all-targets --locked --offline -j 4 -- -D warnings` | Passed |
| Format | `cargo fmt --check` | Passed |
| Dependency vulnerabilities | `cargo audit --no-fetch` | 0 vulnerabilities; 5 accepted warnings (unmaintained 4: chrono, zbus_names, zvariant, zvariant_derive / yanked 1: pin-project-lite). Based on the information downloaded to the PC (1596 entries) |
| Release check | `cargo check --release -p bridge-daemon` | Passed |
| Release dependencies | `cargo tree -p bridge-daemon -e normal,build,features` | `test-hooks` does not appear at all (0 entries) |
| Flutter | `flutter analyze` / `flutter test` (full, once) | No issues / **586 passed**, 0 failed |
| Android unit test | `./gradlew --offline --no-daemon :app:testDebugUnitTest` | BUILD SUCCESSFUL. However, in this invocation `:app:testDebugUnitTest` was **UP-TO-DATE** (not run again because the inputs were the same), so the reported result is the XML from the previous run (2026-12-07 23:44): 13 test bundles, 161 tests / 0 failures / 0 errors / 12 skipped (`BridgeInteropTest`) |
| Linux | To be added to the table below | |

### Counts by crate (passed / failed / ignored, including doc tests)

| Crate | passed | failed | ignored |
|---|---|---|---|
| admin-view | 88 | 0 | 0 |
| agettalk-desktop | 62 | 0 | 0 |
| bridge-admin (lib 227, alloc 16, frames 31, locked_versions 3, protocol 136, doc 96) | 509 | 0 | 6 |
| bridge-admin-cli (lib 19, pipe 1) | 20 | 0 | 0 |
| bridge-daemon (lib 400, bin 50, log_filter 2, recover_cli 2, rooms_live 10, security 61, doc 11) | 536 | 0 | 1 |
| bridge-os (lib 5, exe_identity 12) | 17 | 0 | 0 |
| bridge-protocol | 29 | 0 | 0 |
| bridge-pty (lib 61, pty_session 16) | 77 | 0 | 0 |
| bridge-remote | 118 | 0 | 1 |
| bridge-rooms | 154 | 0 | 0 |
| bridge-security (lib 99, doc 5) | 104 | 0 | 1 |
| bridge-storage | 296 | 0 | 4 |
| **Total** | **2010** | **0** | **13** |

`ignored` tests (13) are not counted as passes. They are the same tests as in the previous record.

### Failed tests

None. No tests failed in this run, and the failing tests were not re-run individually.

### Not verified this time

- **Linux is left blank in this section.** Linux results for the same HEAD are to be added to the table below.
- **macOS and Swift were not run.**
- Real devices such as iPhone and Duo were not tested.
- Access through the real external network (internet) (C6/G4) was not run.
- The Windows installer was not rebuilt.
- The 12 Android `BridgeInteropTest` tests are optional tests that are enabled only when the real Bridge executable path is given, so they were **skipped** (not passed).
- The Android unit tests were not run again in this invocation; the previous result was reused (see the table above). The Android source has not changed since the previous run, but it was not newly run this time.
- `SKIPPED` and `ignored` are not passes.

## AI group chat · delegation (MCP) · scheduling (S13+), run date 2026-12-09, branch `feature/ai-cli-rooms` (uncommitted work tree)

Environment: Windows 11, Rust 1.100.1, Flutter/Dart 3.13.7, Gradle 9.3.1. **Real CLIs, real devices, Mac, iOS and external networks were not run.** Delegation, the MCP server, scheduling and standing approval all have their build gates off.

| Item | Command | Result |
|---|---|---|
| Format and lint | `cargo fmt --all`, `cargo clippy --workspace --all-targets -j 1 -- -D warnings` | Passed (exit 0) |
| Rust full | `cargo test --workspace --no-fail-fast -j 1` | **2838 passed / 0 failed / 13 ignored** (after the review fixes) |
| Flutter | `flutter analyze` / `flutter test -j 1` | No issues / **930 passed, 3 skipped, 0 failed** (after the review fixes; the one failure was fixed by updating the test to match the change in allowed error codes) |
| Android JVM | `gradlew --offline :app:testDebugUnitTest` | BUILD SUCCESSFUL (after the review fixes, including the new 3-kind approval rejection tests) |
| Dependency vulnerabilities | `cargo audit --no-fetch` (DB from 2026-12-03) | 0 vulnerabilities, 5 warnings (unmaintained 4, withdrawn 1). No issues flagged for the new dependencies (jiff, jiff-tzdb, toml_edit, toml_writer). The DB is 6 days old |

### Independent security review (3 read-only reviews) and fixes
- Delegation, MCP and approval: no access without a token, turning agent output into commands, or a signature-reuse path was found. Fixed: per-task completion code; unlock after stopping the channel when delivery is unknown or on cancel; MCP handling run separately; serialization of the delegation limit; revocation of all tokens on emergency lock; token-leak filter and output mask; write-instruction length limit and signature text v2; waiting deadline; re-check when the parent task ends.
- Root folder and CLI registration: no path escape or argv injection was found. Fixed: registration write run separately with a re-check just before; temp file written first, then CAS and rename; project folder identity passed along; sensitive folder (`ai_cli_config`); rejection of wrong `@`/`#` words; reserved handles; stronger version detection, and so on.
- Phone signing and cards: confirmed that the gate cannot be bypassed. Fixed: warning for hidden characters and lock on the signing button; fail-closed comparison and re-comparison just before signing; allowing new enum values; cleanup on lock; protection of cards while waiting.
- Real defects first revealed by the tests: MCP config JSON validation always failed; delegation queue FIFO order; the MCP `get_messages` body path; phone turn/typing handling.

### Unresolved / decisions needed before turning on (required before the gates are enabled)
- `ro` (read-only) is advice, not a sandbox. Standing approval and the delegation gate stay off until this is decided.
- The phone cannot directly verify the scheduling policy (overlap, retry, etc.) or the definition hash (the card shows only the hash). Schedule id mismatch on the tzdb re-approval path.
- The `ai.approve` signature does not bind the selected option. The 3 new approve-v1 vectors and native signing are not written yet (gate off).
- If the parent of `waiting_child` ends, the child tasks keep running. The output mask covers only the channel's own token; up to the first 7 bytes may be visible at the read boundary.
- Not verified: real CLIs (limit wording, MCP connection, model list), real devices, Mac/iOS/Linux runs, real behavior of Windows `subst` and file IDs, external network (port forwarding), signing and distribution.

### Second review (2026-12-09, independent review of the fixed code) results and fixes
- Problems confirmed: the project lock of a stopped channel was released before the process ended; `dispatching` got stuck in a race with unknown delivery; cancel reported success while child tasks remained; a rejected `final` message was left in the record; cleanup deleted folders still held; false report in fan-out cleanup; a race in token issuance; backup cleanup deleted another agent's backups.
- All were fixed and tests added. They passed in the later full test (table above).
- Remaining limits: if ConPTY redraw splits a token across two reads, the output mask may miss it (needs confirmation on Windows: `env | findstr AGETTALK` in a narrow terminal); there is no owner command to release the lock of a stuck channel; the `textEquals` watch condition is not implemented (it conflicts with the rule that channel output is not read; decision needed); when the parent task ends while running, read-only child tasks continue until their own expiry; the new Swift tests were not run on a Mac.

## Agent browser (steps 1–7, 2026-12-15 to 2026-12-16), branch `feat/browser-core`

All four browser build gates (`mcp_browser`, `browser_credentials`, `browser_live_view`, `browser_remote_control`) are **off** in this build, so nothing here is reachable by an owner or an agent yet. This section records only what the design document (`docs/design/agent-browser.md` §6–§9) and the commit messages state was run; no new run was made when it was written. Requirement rows: SEC-WEB-01..10 (SECURITY_REQUIREMENTS); threats: T92–T100.

| What | How it was run | Result recorded |
|---|---|---|
| Unit tests of the browser crate, storage, rooms, daemon, admin and CLI parts | Per step, only the changed crates (`cargo test -p bridge-browser --lib`, `-p bridge-os --lib`, `-p bridge-rooms --lib features`, `-p bridge-daemon` `browser::`/`mcp::`/`mcp_cred`, `-p bridge-storage`, `-p bridge-admin`; admin-view tests) on Windows | Written and run during development of each step; **no full `cargo test --workspace` result for this branch is recorded here** (run once at the end of all work, per the owner's rule) |
| Live Edge tests, opt-in (`cargo test -p bridge-browser --test edge_live -- --ignored`; `cargo test -p bridge-daemon --test browser_live -- --ignored --nocapture`: `the_real_edge_end_to_end`, `credential_fill_on_the_real_edge`, `credential_fill_refuses_a_wrong_origin_on_the_real_edge`, `credential_fill_hash_routes_and_certificate_errors_on_the_real_edge`, `live_view_on_the_real_edge`) | **Run once manually on Windows 11 with the system Microsoft Edge** (Edge 159, per the design doc) against local loopback servers; not in any automatic run | Recorded in the design doc as checked: popups to an unlisted origin never connect, WebSocket and preconnect to an unlisted origin never connect, a nested dedicated worker's fetch obeys the after-fill lock, a redirect hop is refused, downloads denied, a self-signed https page can not be pressed through and nothing is filled on it, masked live frames of a page with a filled password input, kill on drop, no leftover `msedge` or profile folder |
| Dart (phone) tests: `test/protocol/ai_browser_test.dart`, `test/session/ai_talk_browser_test.dart`, `test/ui/talk_browser_ui_test.dart` | Written with step 7 | Pass/fail and counts not recorded here |

### Not verified

- **Unix (Linux, macOS):** `launch/unix.rs` and `bridge_os::parent_death` were written without a Unix target and never compiled or run; no Edge was started on Linux or macOS. Must be checked on a host before any gate opens.
- **Swift and Kotlin:** both still refuse the approve-v1 kind `browser.credential` (off); Swift was not compiled here.
- **iPhone:** the live view sheet (privacy overlay, lifecycle on a real lock), the saved-login card and the signing flow were not run on a real iPhone.
- Authenticode (`WinVerifyTrust`) of `msedge.exe` is not checked yet (design §4 item 5).
- The value scan's limits (design §4 item 1) and the live view's masking gaps (design §8, T100) are stated limits, not test results.
- Live Edge tests were run once and are not part of any repeatable run; a newer Edge may change `proxyServer` per context, worker interception or the security-state events, and the tests would have to be run again.
- No independent security review of this feature was done; the review fixes (steps 5, 6, 7) came from the project's own reviews.
