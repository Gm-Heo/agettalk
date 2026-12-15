<!-- 2026-12-04, copied as-is from the architect agent's design. Read-only analysis; not yet implemented or verified. -->

# AGETTALK Bridge macOS·Linux Support Design (read-only analysis, 2026-12-04)

No files were modified, built, or run. This reflects the 2026-12-04 coordinator message (Linux is a headless PC with no screen; Mac is Apple Silicon arm64).

**Key conclusions**
- On non-Windows platforms right now, four areas block Bridge from starting: key protection, data-folder checking and locking, the HKCU rollback record, and the admin IPC.
- All four are already behind a trait or stub boundary. So a Unix implementation can be attached next to the existing code with few changes to the Windows code.
- There is one exception. `record.rs` mixes registry I/O with decision logic, so it needs refactoring. This is where Windows has the largest risk.

---

## 1. Windows-specific points and Unix replacements

### bridge-storage

| # | Location | Now | Unix replacement |
|---|---|---|---|
| W1 | `crates/bridge-storage/src/protect.rs:66-75` `platform_protector` | DPAPI. Otherwise `Unsupported` | Add a `WrappedKek` protector (AES-256-GCM, ring). The KEK is obtained from: **macOS Keychain**, **Linux password key file (Argon2id)**. §2.1 |
| W2 | `crates/bridge-storage/src/lib.rs:30-49` | Re-exports of `acl`, `record`, `test_support`, `Recovery` under `cfg(windows)` | Add `acl_unix` and a record-file backend, and split the cfg per platform |
| W3 | `store.rs:64-69, 168-174, 331-560, 887-899` (`open_checked` returns Unsupported), `905-1105` (`inspect`, `finish_start` are windows-only) | The whole start, decision, and commit flow compiles only on Windows | The flow itself is platform-independent. Remove `#[cfg(windows)]` and change only `CheckedDir` and `RecordStore` to per-platform types. Delete the empty `RecordStore` at `store.rs:544-560` |
| W4 | `acl.rs` whole file (1166 lines: SDDL/DACL, volume GUID, reparse, `PathId::of`) | NTFS ACL checks, creation with a protected DACL | A new `acl_unix.rs` exposes the same API (`CheckedDir::prepare/lock/path_id`, `LockedDir::check_contents`, `VerifiedDir::{layout,recheck}`, `DirError`). Rules in §2.2. The `Layout` decision (the match at `acl.rs:1043-1050`) is a pure function, so it moves to a shared module |
| W5 | `fsutil.rs:62-165` Windows implementation. `167-184` is Unsupported | `MoveFileExW(WRITE_THROUGH)`, share-mode-0 lock | `durable_rename`: where an existing file must not be overwritten, Linux `renameat2(RENAME_NOREPLACE)`, macOS `renamex_np(RENAME_EXCL)` (also needed for directory `store.init→store`), then fsync the parent directory. `DirLock`: `openat(O_NOFOLLOW\|O_CLOEXEC)` and `flock(LOCK_EX\|LOCK_NB)` |
| W6 | `fsutil.rs:21-38` `write_new`, `replace` (`File::create`) | On Windows the DACL is inherited, so there is no problem | On Unix the mode can become 0644 depending on umask, and then the self-permission check fails. Specify explicitly: files with `OpenOptionsExt::mode(0o600)`, folders with `DirBuilderExt::mode(0o700)` (including `create_dir` at `store.rs:1519`) |
| W7 | `bridge.db` and journal created by SQLite | Default permission 0644 & ~umask | In `third_party/libsqlite3-sys/build.rs`, add `-DSQLITE_DEFAULT_FILE_PERMISSIONS=0600` on Unix. The journal follows the DB's mode. Also set `UMask=0077` in the systemd unit (double defense) |
| W8 | `record.rs` (1960 lines). The `reg` module at `69-72` and `1632-1958`, `RegFlushKey`, `REG_BINARY` check (`1216`) | The `A`/`B` values in HKCU, flush after set | Extract a slot backend trait (`flush/read/set/delete/check_permissions`). Windows keeps the current `reg`, Unix uses file slots. The decision logic (`decide`, `decode`, ordering rules) stays as is. §2.3 |
| W9 | `store.rs:131-137` `record_root` (HKCU path string), `daemon config.rs:132` `RECORD_ROOT` | Registry key | On Unix it is an absolute directory path. Give `RecordRoot::parse` a per-platform version; a `test-hooks` build accepts only paths with the test marker |
| W10 | `cfg(windows)` in `test_support.rs`, `record/tests.rs`, `acl/tests.rs`, `store/tests.rs` | Isolated HKCU root | Unix test support uses a record root in a temporary directory. Rewrite the decision-logic tests so they do not depend on the backend |

### bridge-admin

| # | Location | Now | Unix replacement |
|---|---|---|---|
| W11 | `transport/mod.rs:84-87` re-export, `656-737` `unsupported` module | Pipe, Windows only | A new `transport/unix.rs` implements the same public API (`AdminTarget`, `AdminListener{bind,usable_instances,monitor,accept}`, `HealthMonitor::health`, `PendingConn::verify_after_first_read`, `connect`, `os_random`). Uses tokio `UnixListener`/`UnixStream`. §2.4 |
| W12 | `transport/mod.rs:566-580` `ERROR_PIPE_NOT_CONNECTED` in `PipeReader` | Already split by `cfg!(windows)` | On Unix it is handled as EOF as is. No change |
| W13 | `transport/windows.rs` (3823 lines) and 6 `windows_*_tests.rs` files | Overlapped I/O, impersonation | Do not touch. The Unix side needs roughly 600–900 lines |
| W14 | `process_token.rs:241-262` `AllowedProcess{user: Sid}`, `check_current_process` | Elevation, IL, AppContainer, RID 500, restricted SID refusal | Change the user of `AllowedProcess` to a platform-neutral `UserId` (Windows `Sid`, Unix `uid_t`). The Unix policy refuses `uid==0`, `euid==0`, `uid!=euid`, `gid!=egid` (no root and no setuid). `user()` is used only in the doc test at `process_token.rs:229-238` |
| W15 | cfg in `bridge-admin/tests/common/test_dir.rs`, `tests/locked_versions.rs` | Windows only | Create Unix test directories; if dependencies are added, also update the fixed version list |

### bridge-daemon

| # | Location | Now | Unix replacement |
|---|---|---|---|
| W16 | `config.rs:136-142` `default_data_dir` (only Windows returns `Some`), `bridge-admin-cli/src/lib.rs:27-29`, `apps/desktop/src/main.rs:39-57` | `%LOCALAPPDATA%\AGETTALK` computed separately in three places | Gather into one place (e.g. `bridge_admin::paths`). Linux: `$XDG_DATA_HOME/agettalk` (default `~/.local/share/agettalk`). macOS: `~/Library/Application Support/AGETTALK`. Records and keys: Linux `$XDG_STATE_HOME/agettalk/`, macOS `~/Library/Application Support/AGETTALK Guard/`. Environment variables are accepted only when they are absolute paths |
| W17 | `exit.rs:122-146` `terminate` | Windows uses `TerminateProcess`. Unix uses `std::process::exit` | **On Unix, `exit` runs SQLCipher's atexit handlers.** This is exactly the problem the module description (`exit.rs:13-16`) warns about. Change to `libc::_exit(code)` |
| W18 | `exit.rs:523-561` `console::register` (Unix does nothing), `main.rs:976-990` | SIGTERM goes to `console.quit()` like Ctrl-C. If unsaved items exist it does not end, and systemd eventually sends SIGKILL | Move SIGTERM and SIGHUP to `CloseEnd` (normal exit, code 5 after the time limit). To work even if the runtime is stuck, use `signal-hook-registry` (already in Cargo.lock), a self-pipe, and a dedicated thread. **Do not use signal-mask blocking** (because child CLIs inherit the blocked mask). Register at the very start of `main`, before creating the runtime. The time limit value is decision D5 |
| W19 | `main.rs:16-17` (`mod recover` is windows-only), `1115-1147` `recover_main`, `recover.rs:118-150` | Windows only | After W3 and W8, remove the `cfg` restriction. The message text "registry key, DPAPI" (「레지스트리 키·DPAPI」) is split per platform (`recover.rs:279`) |
| W20 | `netif.rs:20-114` (GetAdaptersAddresses), `115-121` (empty list) | Windows only | Use `getifaddrs` (libc). Select only entries that are `IFF_UP` and not loopback; filtering stays as the existing `is_lan_bindable` |
| W21 | `rooms/files.rs:37-60, 122-150` `read_owner_file` | Windows opens and holds every parent folder and refuses reparse points. Unix refuses only a symlink in the last name | Unix rules: `canonicalize(path) == path` (no link anywhere in the parents), open with `O_NOFOLLOW\|O_NONBLOCK`, the opened handle's `fstat` dev/ino must match the canonical path, a regular file, size limit. The Windows approach of holding folders (to prevent renaming) has no Unix equivalent. Since it is within the same-user scope, record it only as a limitation |
| W22 | "console window / Windows" wording at `main.rs:181, 1818-1824`, `exit.rs:278-320`, `bridge.rs:2205` | Windows wording | Split into per-platform text (SIGTERM, logout, system shutdown) |
| W23 | `build.rs` (daemon, cli, desktop) | Links `.res` only when `msvc` | No change |

### Other crates and GUI

| # | Location | Now | Unix replacement |
|---|---|---|---|
| W24 | `bridge-security/src/safe_path.rs:158-268` (Windows), `270-320` (Unix implementation exists), Unix test `577` | A Unix implementation and tests already exist but have never been run | Run in a Linux container. Mark macOS case-insensitive APFS as unverified |
| W25 | `bridge-pty/src/session.rs:214` | ConPTY DSR responder is Windows only | No change for Unix. Run `tests/pty_session.rs` on Linux (bash/zsh) |
| W26 | `apps/desktop/src/launch.rs:35` (`agettalk-bridge.exe`), `52-66` `plain()` (`\\?\`), `111-125` creation flags, error 740 and NTSTATUS mapping | Windows | Split file names with `cfg` (`.app/Contents/MacOS/agettalk-bridge`). `CommandExt::process_group(0)`. Map exit codes to signal numbers |
| W27 | `apps/desktop/src/main.rs:61-87` MessageBox, `fonts.rs:3-28` (`malgun.ttf`, `gulim.ttc`) | Windows fonts | On macOS use `/System/Library/Fonts/AppleSDGothicNeo.ttc` (index 0). Messages go to stderr (already implemented) |
| W28 | `admin-view/src/text.rs:63, 80, 272, 1149, 2257, 2278, 2304, 2395`, `admin-view/src/exit.rs:6, 30` | `%LOCALAPPDATA%`, Windows firewall, error 740, `STATUS_STACK_BUFFER_OVERRUN` | The CLI also uses this wording. Split the constants with `cfg`, but do not change a single character of the Windows strings |
| W29 | `installers/unix-bridge.sh:1-45` | Default is exit 2, unsupported archive files | Change to the §5 packaging |

### Dependencies and Cargo

**SQLCipher (`third_party/libsqlite3-sys/build.rs:200-280`)**
- On non-Windows platforms it follows upstream behavior as is. Linux links dynamic `libcrypto`, so the build needs `libssl-dev` and the runtime needs OpenSSL. On macOS, without `OPENSSL_DIR` it uses CommonCrypto.
- **Recommended:** change the condition to "use libtomcrypt unless OpenSSL is explicitly requested", so all OSes use libtomcrypt. Keep the `advapi32` link for Windows only. Also add `SQLITE_DEFAULT_FILE_PERMISSIONS=0600` on Unix.
- Reason: fewer providers to review, and headless Linux and Docker do not need OpenSSL.
- The ADR-0004 RNG caution remains. On Unix, if `/dev/urandom` fails, it falls back to `_rng_ansic`.
- Update `AGETTALK_PATCH.md`.

**eframe (`apps/desktop/Cargo.toml`, `glow` only)**
- Expected to compile as is on macOS.
- On Linux, **it does not compile**, because winit has no `x11`/`wayland` feature. Linux is headless, so the GUI is not built (decision D4). desktop is already outside `default-members`.

**ring, russh (ring), mysql_async, tokio-postgres, oracledb (vendored), portable-pty (nix)**
- Crates that support both Linux and macOS. Only a C compiler is needed.

**New direct dependencies (approval needed, D3)**
- `argon2 =0.6.0`: already in Cargo.lock via `ssh-key`. Pure Rust (RustCrypto).
- `security-framework` (macOS only, latest 3.7.0, MIT/Apache): FFI bindings to Security.framework. No C build; only linking. Not pure Rust.
- `signal-hook-registry`: already in Cargo.lock via tokio.
- `libc =0.2.191`: bridge-security already uses it on Unix. Add it to bridge-storage, bridge-admin, and bridge-daemon.
- Do not use `rustix` (safe API), because it would be a new direct dependency. Instead, use libc wrappers with `#[allow(unsafe_code)]` and `SAFETY` comments, as the Windows code does.

**Secret Service**
- Excluded from this scope (headless). When added later, use `secret-service` (zbus; zbus is already in the lock as a GUI dependency).

**Recommended new crate `crates/bridge-os`**
- Contents: a small crate collecting Unix system calls. Dependencies are `libc`, and `security-framework` on macOS only. **It must have no C build dependencies.**
- Reason: with no ring or SQLCipher, `cargo check/clippy --target aarch64-apple-darwin -p bridge-os` can run in a Linux container without the SDK. That means Mac-only FFI can be compile-checked here.

---

## 2. Security design

### 2.1 Key protection

**Common core (platform-independent, testable on Windows)**
- `WrappedKek` implements `KeyProtector`.
- Blob format: `AGTWRP01 | nonce(12) | AES-256-GCM(KEK, aad="AGETTALK/bridge-storage/v1/<purpose>", secret)`.
- Unwrapping for another purpose, tampering, or a different KEK are all refused as authentication failures. The same property as the DPAPI tests (`protect.rs:171-191`) can be tested on this PC.
- One KEK per user (32 bytes, `getrandom`), kept in memory for the process lifetime (Zeroizing).

**macOS: Keychain**
- Store the KEK as a generic password in the login keychain (service `io.initl.agettalk.bridge`, account `kek-v1`).
- The legacy keychain is not synced with iCloud.
- Create a new one only on `ItemNotFound` (`SecItemAdd` refuses if it is a duplicate). If the user denied access, if interaction is impossible (SSH), or if the keychain is locked, startup is refused with `KeyLocked`.
- Opening an existing store with a new KEK fails to unwrap the key/record and is refused. So no orphaned store or new identity is created (fail-closed).
- **(Added after S2 review, 2026-12-04) Until S5, `platform_protector()` on macOS refuses with `Unsupported`, as on Linux, and never calls the Keychain at all.** This is because a start that does not open the store must not leave behind a new Keychain item alone. The Keychain code (`keychain` in `protect.rs`, `bridge_os::keychain`) is kept as is. **In S5, creating an item is allowed only when the data folder is empty (first run).** If an existing store exists but the item is missing, do not create a new one; refuse to start.
- Limits:
  - For unsigned builds, the cdhash changes on every rebuild, so the "allow" prompt appears again.
  - Processes the same user has allowed, and transfers via Migration Assistant, are out of scope (same level as DPAPI).
  - The Data Protection keychain requires signing and entitlements, so it cannot be used.

**Linux (headless): passphrase-locked key file. No plaintext fallback**
- Location: `$XDG_STATE_HOME/agettalk/bridge-key`. Folder 0700, file 0600, owned by uid, nlink 1, no links. Checked with the same checker as the data folder.
- Format: `AGTKEK01 | kdf=argon2id | m_kib,t,p | salt16 | nonce12 | GCM(Argon2id(pass), KEK, aad=entire header)`.
- Default parameters are m=64 MiB, t=3, p=1. They are stored in the header, so they can be raised later.
- The passphrase is at least 12 characters.
- Commands:
  - `agettalk-bridge init-key`: enter twice at a TTY. Refused if the file already exists.
  - `agettalk-bridge change-passphrase`: only re-wraps the KEK.
- If the key file does not exist, the daemon refuses to start and says "run init-key first". It does not create one silently.

**Unlock flow under systemd (default is automatic start + manual unlock)**
1. On boot, the user unit in linger state starts `agettalk-bridge`. Because stdin is not a TTY, the daemon opens only the **unlock socket** before opening the store. Location: `$XDG_RUNTIME_DIR/agettalk/<path hash>.unlock` (folder 0700).
2. In this state, neither the network nor the admin IPC is opened, so nothing is served.
3. The owner runs `agettalk-admin unlock-keys` over SSH. The name was chosen so it does not collide with the existing `unlock --epoch` (lifting the emergency block).
4. The client checks the owner and 0700 of the socket folder and connects. Only then, after confirming `peer_cred().uid == my uid`, does it send the passphrase.
5. The daemon also checks the uid of the connecting side. It runs Argon2 with the received passphrase and tries to decrypt the KEK.
   - If wrong, it waits for 1 second and keeps waiting.
   - If correct, it answers OK, closes and unlinks the socket, and proceeds to the normal start (`Store::open`, admin IPC, network).
6. The protocol is a small fixed format (`AGTUNL01 | len | pass ≤1024B` → 1-byte code). It is kept separate from the admin protocol, and the passphrase buffer is zeroized.
- When run directly in a terminal, input is taken from the TTY without echo (libc termios).
- `agettalk-admin status` shows "waiting for unlock" if there is no admin socket and only the unlock socket exists.

**A10 pros and cons (documented)**

| Mode | Protection | Downside |
|---|---|---|
| (a) Default: manual unlock | Without the passphrase, the disk or backup cannot be opened | Must unlock over SSH after every reboot. Mobile access is impossible until then |
| (b) Optional later: TPM2 unattended unlock (`systemd-creds --user`, `LoadCredentialEncrypted`) | Prevents disk theft | Useless against anyone who boots the same PC or the same user's code. Requires systemd 256 or later |
| (c) Key file without a passphrase | Effectively plaintext | Not provided |

- Malware running as the same user can intercept the moment of unlock even in (a). This is out of scope.
- Strength against offline guessing depends on the passphrase strength and the Argon2 cost.
- Even after changing the passphrase, an old key file copy and the old passphrase still unwrap the same KEK. Replacing the KEK is future work.

### 2.2 Data-folder permission check (`acl_unix.rs`, same intent as Windows F2)

- Accepts only absolute paths. Starting from `/`, opens each component with `openat(O_NOFOLLOW|O_DIRECTORY)` and **fstat's the opened handle**. Does not follow links; refuses them.
- Conditions for parent folders: owned by root or by my uid. Refuse if group or other have write permission. However, a folder that has the sticky bit and is owned by root is allowed. This makes it match the Windows rule that "another account cannot swap the next name."
- The data folder and all entries inside it: owned by my uid, `mode & 0o077 == 0` (other accounts cannot even read), files must be regular files with nlink 1, and subfolders may only be `store` and `store.init`.
- When newly created, they are made as 0700/0600 from the start. Existing loose permissions are not fixed but refused (same as Windows).
- Only local filesystems are accepted: on Linux, refuse if `statfs`'s f_type is NFS, CIFS, SMB2, 9P, or FUSE; on macOS, it must be `MNT_LOCAL`.
- Linux POSIX ACL: if the group bits of the mode are 0, the mask is 0 and has no effect. The mode check is sufficient.
- **macOS extended ACLs** take effect regardless of mode bits. If the data folder or entries inside it have an extended ACL, refuse (`acl_get_fd_np`, Mac-only FFI). ACLs on parent folders are not checked. This is recorded as a limitation (`~` has "everyone deny delete" attached by default).
- PathId = SHA-256(`"agettalk-data-dir-unix-v1\0"` ‖ realpath bytes).
- Single instance: based on the verified folder fd, open `bridge.lock` with `openat(O_NOFOLLOW|O_CLOEXEC, 0600)` and apply `flock(LOCK_EX|LOCK_NB)`. If the process dies, the kernel releases it; because of CLOEXEC, it is not passed to PTY children. Also confirm that the dev/ino of the lock file is the file in the list (same role as Windows' `LockNotListed`).

### 2.3 Rollback record without the registry

- Location: `<guard root>/rollback/<path id hex>/A`, `.../B`. The guard root is outside the data folder and receives the same permission checks.
- Map the "set, then flush" meaning exactly: write to a temporary file → `sync_all` → `rename` (overwrite) → fsync the slot folder. On macOS, std's `sync_all` uses `F_FULLFSYNC`.
- When opening, fsync the slot folder and both files, then read (corresponds to Windows `OpenFlush`).
- If a `.tmp` remains, ignore it but do not delete it.
- The value format (`AGTREC01`, checksum, protected with `KeyPurpose::RollbackRecord`), `decide`, A/B alternation, and the FORGET deletion order use the same code as Windows.
- **Honest limits:**
  - The same user and root can modify the files.
  - Restores in which the **data folder and the record go back together** are not detected, such as Time Machine, whole-home backups, btrfs/zfs snapshots, or VM images. This is the same kind of limit as HKCU (NTUSER.DAT), and on Unix whole-home backups are common, so it applies more often.
  - Only the case where just the data folder is replaced with an old copy is detected.
  - Power-loss testing has not been done. It depends on the ext4 `data=ordered` and directory fsync behavior on Linux.

### 2.4 Admin IPC: Unix domain socket

- Paths:
  - Linux: `$XDG_RUNTIME_DIR/agettalk/admin-<hash>.sock`. If `XDG_RUNTIME_DIR` is missing or is not owned by the user with 0700, refuse and do not fall back to `/tmp`.
  - macOS: `confstr(_CS_DARWIN_USER_TEMP_DIR)`/agettalk/. To stay within the 104-byte `sun_path` limit, truncate the hash to 32 hex characters.
  - The hash is built from the (dev, ino) of the existing data folder and the uid. This is the same as how the Windows pipe name comes from the folder ID.
- Server:
  - Bind after opening the store (= after holding the flock). The order is the same as `daemon/src/admin/mod.rs:290`.
  - A leftover socket is unlinked only when it is "a socket owned by our uid and connect returns ECONNREFUSED." Since the lock is held, there is no race.
  - Bind under umask 077 so the socket is 0600.
- Checking the connecting side: from tokio `UnixStream::peer_cred()` (Linux `SO_PEERCRED`, macOS `getpeereid`), the uid must equal my uid. A root connection has a different uid, so it is refused automatically.
  - Unix credentials are fixed at connect time. So the check can be done **before the first byte is read**. There is no "who wrote the last byte" race (A6) caused by impersonation on Windows.
  - The API name (`verify_after_first_read`) is kept; the documentation notes that on Unix the check happens first.
  - PIDs are not used (same principle as Windows).
- Client-side check of the server: before writing, lstat the socket folder to confirm it is owned by my uid and is 0700; after connecting, confirm `peer_cred().uid == my uid`. This plays the same role as the Windows "check the pipe owner before writing."
- Capacity: limit the number of connections with a semaphore to keep the meaning of `PIPE_INSTANCES=16` and `MAX_CONTROL_CONNECTIONS=5`. The rest is for first frames such as LockNow. `HealthMonitor` computes whether the accept loop is alive and how many slots remain.
- Limits:
  - There is no general Unix equivalent of AppContainer or low IL. Same-uid sandboxes such as flatpak and snap can connect if they can see the socket. Sandboxed macOS App Sandbox apps are blocked by default.
  - Malware running as the same user is out of scope (same sentence as in the existing documents).
- Process policy: §1 W14.

### 2.5 Single instance

The `flock` on the data folder is the only guarantee (§2.2). **S9 change (S7 review):** A lock is also placed while waiting for unlock. The waiting daemon holds `$XDG_RUNTIME_DIR/agettalk/unlock-<16 characters>.lock` with `flock` before creating the socket. A second start on the same data folder does not delete the first one's socket and ends with `AlreadyWaiting` (code 1). The lock file is not deleted (tmpfs). After unlocking, the data-folder lock again provides the guarantee as it does now.

---

## 3. Owner decisions (brief)

| # | Decision | Recommendation |
|---|---|---|
| D1 | Default unlock method on Linux | **Automatic start + SSH `agettalk-admin unlock-keys` on every boot.** TPM2 unattended unlock is an optional later choice (enable after a warning). A key file without a passphrase is not provided. Same direction as line 149 of ADR-0004 |
| D2 | SQLCipher crypto provider | **libtomcrypt on all three OSes** (OpenSSL and CommonCrypto are not used) |
| D3 | New direct dependencies | `argon2 =0.6.0` (already in lock), `security-framework 3.7.x` (macOS only), `signal-hook-registry` (in lock), add `libc` to storage/admin/daemon. Approval recommended |
| D4 | Linux GUI, macOS menu bar | Linux GUI is not built (headless). The macOS menu bar is deferred together with the Windows tray (B2, tray-icon approval needed); for now only the window GUI and LaunchAgent. Accessibility and screen recording (TCC) come when PC control features (I2/I3) are added |
| D5 | Grace period for normal exit after SIGTERM on Unix | **20 seconds** instead of Windows' 4 seconds (OS constraint). systemd `TimeoutStopSec=30`, launchd `ExitTimeOut=30`. The Windows value is not changed |

---

## 4. Implementation order (each is one senior-coder session's worth)

Notation: [here] = verified on this PC's Windows or a Docker Linux. [owner] = verified on a real device. [Mac needed] = cannot be run without a Mac.

**S0. Linux build base and check environment** (implementer. However, the build.rs patch is reviewed by senior)
- Files: `third_party/libsqlite3-sys/build.rs` and `AGETTALK_PATCH.md` (libtomcrypt for all OSes, `SQLITE_DEFAULT_FILE_PERMISSIONS=0600`), `scripts/linux-check.sh` and a Dockerfile (new, not CI).
- To do: fix the Linux compile errors of `cargo check --workspace --exclude agettalk-desktop`. Since these are stub paths, expect mostly warning-level issues.
- [here] Run check in a container, and run tests of pure crates (protocol, rooms, security, pty). On Windows, rerun the storage tests to confirm the Windows branches are unchanged.

**S1. `crates/bridge-os` (Unix system calls)** (senior)
- Contents: openat path traversal, fstat judgment, flock, rename that does not overwrite existing files and folder fsync, getifaddrs, `_exit`, TTY input without echo, uid/gid checks, statfs local judgment. macOS only: extended ACLs, `MNT_LOCAL`, `confstr`.
- Tests: refuse files and folders created by a second uid; refuse symlinks and hardlinks; flock contention; rename collisions.
- [here] Container tests. With root, `useradd` can be used to actually run tests with another uid. `cargo check/clippy --target aarch64-apple-darwin -p bridge-os`.
- [Mac needed] Actual behavior of extended ACLs and `MNT_LOCAL`.

**S2. Key protection** (senior, bridge-storage. Sequential with S3 and S4)
- Files: `protect.rs` (`WrappedKek`, key file format, Argon2), `bridge-os` (Keychain module), `daemon main.rs` (`init-key`, `change-passphrase`).
- Tests: round trip, purpose separation, tampering, wrong passphrase, parameter caps (refuse if the m specified in the file is absurdly large), key file permission refusal.
- [here] The format and crypto tests run **on Windows too** (platform-independent code). Key file permissions in the container.
- [Mac needed] Keychain creation and reading, the denial prompt, `KeyLocked` over SSH.

**S3. Data-folder check, lock, Unix implementation of fsutil, and cfg cleanup of the store flow** (senior)
- Files: `acl_unix.rs`, `fsutil.rs`, `store.rs` (cfg cleanup. There is still no record stage on Unix, so the store does not open), `lib.rs`, shared `Layout`.
- [here] Run the entire permission violation table in the container. Windows `acl` and `store` tests must pass unchanged.
- Implementation notes (2026-12-04): `acl_unix.rs` holds the data folder fd and checks only by name (`*at`), then in `check_contents` walks the path again from `/` to confirm it is the same folder (dev/ino) (same role as Windows' `Elsewhere`). Entries are first judged with `lstat`, then opened and checked again to confirm they are the same object. If a child entry is on a different device (mount point), it is refused. For a folder that cannot be opened, the owner is judged with `lstat` and reported as "owned by another account." The real path for PathId is `realpath`, and that path is checked again to confirm it is the same folder (macOS case handling is unverified). Unix `Store::open` runs folder checks, locking, and content checks, then refuses with `Unsupported` (record backends are S4·S5).

**S4. Record backend abstraction (Windows refactoring only)** (senior, **the riskiest step for Windows**)
- Move the `reg::Key`/`Value` use in `record.rs` behind a `SlotBackend` trait. The goal is zero behavior change.
- Tests: the existing `record/tests.rs`, `store/tests.rs`, `recover_tests`, and the record-related tests in `bridge-daemon` must all pass unchanged. A reviewer reviews the diff before and after the change separately.
- [here] bridge-storage and bridge-daemon tests on Windows.
- Implementation notes (2026-12-04): In `record.rs`, the `SlotBackend` trait (`locate` (walks the path, checks links and permissions, creates if needed), `flush_slots`, `read`, `stored` (judges the value kind; on Windows, anything that is not REG_BINARY is `OtherType`), `write`, `remove`, `holds_only_slots`, `display_name`, constants `ABSENT`·`GONE`) and `type Backend = reg::Key`. The `reg` module was moved to `record/reg.rs` with its content unchanged. The fault checks and call order, and `decide`/`decode`/`forget_order`, remain in `record.rs` as they were. `record` is still Windows-only (`Sid`, `RecordRoot`, `acl` dependencies). In S5, the user argument of `locate` and `RecordRoot` (W9) will be split per platform.

**S5. Unix file slot backend, Unix store opening, recover** (senior)
- Files: `record_unix.rs` (or `record/files.rs`), `store.rs`, `test_support`, daemon `recover.rs` and `main.rs:16, 1143`.
- When lifting the refusal in macOS `platform_protector()`: create the Keychain item only in an empty data folder (first run), and refuse if an existing store has no item (§2.1 "added after S2 review").
- Tests: the whole decision table (changed to backend-independent tests and run on both OSes), tests that kill the process (`fault hook`), and the FORGET order.
- [here] container. [owner] on real Linux: opening after reboot, and refusal when only the data folder is restored.
- Implementation notes (2026-12-04): `SlotDir` in `record/files.rs` (§2.3: `<root>/<path id>/A`·`B`, writes to `.tmp`, then fsync and rename, folder fsync; a deleted folder is `ENOENT` = `GONE`). `RecordRoot` on Unix is an absolute path (the one name starts with `agettalk`; test builds only `AGETTALK-Test-`). On Unix, when a generation 1 store with a marker has no record, it is not created anew; it is sent to review (`NoRecord`) (to prevent a second record from appearing through another path spelling or a bind mount). The macOS Keychain item is created only after `KeyProtector::first_run` (empty folder, first run); otherwise it is only looked up, and if missing, `KeyMissing`. On Linux, `KeyFile::unlock`'s protector is received through `StoreOptions` (daemon connection is S7). The daemon `recover` also compiles on Unix, but before S7 it stops at `store_options`. `record/tests.rs` (unit tests of the decision table) is still Windows-only because it is tied to the registry; on the two other OSes, `store::recovery::tests` and `store::tests` run the same table against a real store.

**S6. Admin IPC (UDS) and process policy** (senior, bridge-admin. **Can run in parallel with S2–S5**, since it is a different crate)
- Files: `transport/unix.rs`, `transport/mod.rs`, `process_token.rs` (`UserId`), `tests/common`.
- Tests: connection from another uid is refused (with a real second user in the container); the server's uid is checked before any byte is written; refusal when the socket folder permissions are wrong; handling of a leftover socket; the 17th connection and the 5-control limit; the slot for LockNow. Run the existing `framed_tests` and `typed_tests` on Linux.
- [here] container. [Mac needed] `getpeereid` and `sun_path` length.
- Implementation notes (2026-12-04): `transport/unix.rs` exposes the same public API as Windows. Differences from the design: ① The socket name is not a hash but `admin-<dev hex>-<ino hex>.sock` (no collisions and short; since the macOS temp folder is already about 60 bytes, a 32-hex hash would exceed 104 bytes). The account is handled by a check that `<base>` is dedicated to this account. If the path exceeds `sun_path`, `TargetError::PathTooLong`. ② The socket's 0600 is set not via the whole-process umask but with `fchmodat` right after bind, then checked again (in between, the 0700 folder blocks access). ③ `<base>` and the `agettalk` folder are walked from `/` without links using bridge-os `Dir::open_checked` (parents must be root-owned or mine, with no writes by other accounts), and both must be owned by me with no group/other permissions. Only the server creates `agettalk`; loose permissions are refused, not fixed. ④ A leftover socket is removed only if it is a socket owned by me and a non-blocking connect returns `ECONNREFUSED`. On macOS, a live socket with a full queue also returns `ECONNREFUSED`, so the two cannot be told apart (recorded as a limit, unverified). ⑤ The 16-connection limit blocks accept with a semaphore, so the 17th waits in the kernel queue (on Linux, when the queue is full the client gets `Busy`); a first frame written during the wait is processed if it is accepted even after the client has given up (the direction in which "not confirmed" later becomes a fact). ⑥ New error values: `TargetError::{RuntimeDir, PathTooLong}`, `FolderProblem`, `UntrustedReason::UnsafeFolder`, `ProcessRefused::Ids(IdRefusal)`. On Windows `UserId` is an alias of `Sid`, so Windows behavior is the same. The other-account test is `scripts/linux-check.sh cross-account` (start the container as root and run concurrently as uid 1000 and 1001). The container has `XDG_RUNTIME_DIR=/work/run` (0700).

**S7. Unix lifecycle of the daemon** (senior)
- Files: `exit.rs` (`_exit`, SIGTERM/SIGHUP → `CloseEnd`, self-pipe thread), `main.rs` (unlock socket and TTY input, per-platform wording), `config.rs` (shared paths), `netif.rs`, `rooms/files.rs`, `admin-view/text.rs`.
- Tests: send SIGTERM to a real process and check the exit code; 5 when the grace time is exceeded; the child process's signal mask is empty (`/proc/self/status SigBlk`); unlock socket refusal (another uid, wrong passphrase); keep the "exit-path source check" in `exit_tests`.
- [here] container and Windows (check that the wording constants are unchanged). [owner] stop and poweroff under systemd.
- Implementation notes (2026-12-04): ① Exit: Unix `terminate` = `bridge_os::process::exit_now` (`_exit`). Only SIGINT interrupts (same as Ctrl-C). SIGTERM and SIGHUP go through `bridge_os::signals` (signal-hook-registry 1.4.8, already in Cargo.lock; the handler writes only 1 byte to the self-pipe) and a dedicated thread `agettalk-signals`, which passes them to `end_after_close` as `CloseEnd`. `CLOSE_LIMIT` is 20 seconds on Unix (D5); the code and wording structure are the same as Windows, with only the signal name in the wording. Signals are not blocked, so the child's mask is empty (`tests/signals.rs` checks this via `/proc/self/status`). `recover` also uses `CloseEnd::prepare_for_recover` on Unix. ② Locked startup (Linux, daemon `unlock.rs`): after `Ends::prepare`, before opening anything, `KeyFile::open` (if missing, guide to `init-key` and exit 1; does not create a key) → if stdin is a terminal, TTY with 3 tries (1 second delay on a wrong one); otherwise the `bridge_admin::unlock` socket `$XDG_RUNTIME_DIR/agettalk/unlock-<FNV-1a 64 hex (real path of data folder)>.sock` (same folder checks as the admin socket, 0600; the server does not read before checking the peer uid; the client does not write before checking the server uid). Protocol `AGTUNL01|u16 LE length|passphrase (1..=1024)` → 1-byte reply, once per connection, one at a time, 10-second limit per request; on a wrong passphrase the reply comes after 1, 1, 1, 2, 4, 8, 16, 30 seconds. While waiting, Ctrl-C, SIGTERM, and SIGHUP run `tty::restore_now` and exit 1 (nothing is opened). The unlocked protector goes into `store_options` via `BridgeConfig::key_protector` (`UnlockedKey`, no key in Debug). `agettalk-admin unlock-keys` (Linux) uses only this socket (exit codes 0/1/2/4/5). The waiting indication in `status` remains for S8. ③ Paths are in one place, `bridge_admin::paths` (daemon `config::default_data_dir`, `default_record_root`, `default_key_file`, CLI default folder). ④ On Unix `netif` uses `getifaddrs` (`IFF_UP|IFF_RUNNING`, matching Windows' OperStatus Up), followed by the same `is_lan_bindable` filter. ⑤ On Unix `rooms/files.rs` walks from `/` with `Dir::open_checked` without links and opens with `O_NOFOLLOW`. ⑥ S5 review: on macOS `real_path` keeps the kernel name for folders where the device changes (mount points) (the `real_paths_on_this_mac` test is run by the owner on a Mac); when finding where to write a record, the record root and its parents are flushed every time; if the record root is the same as or inside the data folder, `RecordRootInside` is returned before anything is touched; remote file systems give `RecordError::Remote`; the `KeyMissing` wording and the RECOVERY.md section "when the key is lost." Differences from the design: the socket name uses FNV-1a instead of SHA (bridge-admin has no hash dependency. It is only a name, and a collision would mean the same key file for the same account). The Windows wording in `admin-view/text.rs` (the Korean GUI and CLI text) is split in S8 and S10. E2E: `scripts/linux-check.sh e2e`.

**S8. Bring the headless CLI up to the GUI's level** (implementer. Since it uses existing protocol commands)
- Files: `bridge-admin-cli` (`network show|set` = `NetworkGet/NetworkSet`, `device permission <id> room.create on|off` = `DevicePermissionSet`, `unlock-keys`, the unlock-waiting indication in `status`). Pairing QR is already supported as terminal output (`pairing qr`).
- Keep the confirmation input rules (interactive console only) as they are.
- [here] Windows and container unit tests. **After S6, can run in parallel with S7.**
- Implementation notes (2026-12-04): ① Commands: `network` (= `network show`: where it currently receives, saved settings, this PC's private addresses, warnings), `network set --lan on|off --address A --service-port N --pairing-port N --name X|--default-name` (changes only what is given, on top of the saved values; at least one), `device permission <id> room.create on|off`. All go through the same `admin_view::config::ConfigDialog` as the GUI, print that line and the warnings, and receive the same input exactly in the interactive console (`same network` when turning on network access or changing the address/port while it is on; `yes` when removing permission). Immediately before sending, the new state is checked with `still_valid` (another run, or an emergency block turned on in the meantime → do not send). Send once only. Checks before sending: value rules (`NetworkForm::validate`); nothing changes → 1; turning on or granting permission during an emergency block → 1; revoked device or a device not in the list → 1. `devices` shows the room-creation permission line for each device. ② Limiting follow-up saves after an unknown result (GUI `config_blocks`): the GUI remembers during a run, but the CLI is a new process each time, so on Linux and macOS it keeps a record dedicated to this account in the admin socket folder, `cli-unclear-<dev>-<ino>` (`bridge_admin::unclear`, 0600, `AGTUNC01 <instanceId>` + `network`/`permission <id>` lines). If the result is `configSaved`, it is deleted; if refused (`NotRun`) or not sent, it is left as is; for the rest (unknown result, odd reply), it is shown. (Review fix 2026-12-05) The mark is written **before sending**: after input confirmation, hold the record's lock (`cli-unclear-<dev>-<ino>.lock`, `flock`, not deleted), re-read the record, reapply the same blocks (if this setting became unknown in the meantime, the dialog may differ, so do not send), write the mark, then send. If `configSaved`, delete it; if not sent or refused, revert only the mark added this time (older marks are kept); otherwise leave it. The lock is held until the result is recorded (another run waits up to 30 seconds). If the lock or mark cannot be written, the limit is not sent, and changes that reduce settings are sent with a warning. Even if the wait for an answer ends with SIGHUP or Ctrl-C, the mark remains. If something has been marked during the same daemon run, do not send turning on or granting permission; turning off or removing may be sent again, and the network dialog opens with `saved_unclear`. Records from another run ID are ignored and replaced at the next mark. If the record is damaged or loose, it is not fixed; all limits are refused and the path is reported. **The Windows CLI does not remember between runs** (same as a newly opened GUI). The common rule across clients (GUI and CLI, and two CLIs) can be kept only if the daemon remembers across runs, which requires a protocol change (a new error code) → left as an architecture decision. ③ `status` (Linux): if the unlock socket of this data folder belongs to this account and is actually listening (`unlock::is_waiting_now`, connects without writing), it shows "waiting for key file passphrase" with the `unlock-keys` guidance, exit code 4. It also tries the admin channel once; if it replies (just unlocked, or another run on the same folder), that state is shown too and the code follows from it (review fix 2026-12-05). ④ Pairing uses the existing `pairing start|qr|show|approve|reject|cancel` (QR as a terminal block, comparing the confirmation code and `yes`). Printing the QR contents as text (for pasting into a phone) is not done as in the GUI (the GUI does not keep it on the clipboard either); owner decision if needed. ⑤ Wording: the Windows-only wording in `admin-view/text.rs` (Task Manager in the restart order, stop-save order, log-off, data folder, startup error 740 and Windows error N, firewall warning and guidance, "the port Windows has blocked" in BindFailed) and bridge-admin transport errors (`Windows error N`, WrongDescriptor, etc.) are split with `cfg`, and the Windows strings are byte-identical (`wording_tests::texts_on_linux_and_macos_never_say_windows`). ⑥ S6 review: on Linux `listen(fd, 16)` (instead of the std default SOMAXCONN; from the 17th on the queue fills and gives `Busy`); macOS is as is (the limit in ④ above). The peer uid of server and client comes from `bridge_os::ids::peer_uid` (Linux `SO_PEERCRED`, macOS `getpeereid` directly. tokio's macOS `peer_cred` also calls `LOCAL_PEEREPID`, which fails after the peer has closed). On macOS, the socket folder is refused if it has an extended ACL (`FolderProblem::ExtendedAcl`). A real socket confirmed that the frame of a connection accepted after it closed is still read (free slot; after 16 are all full). `cross-account.sh` passes only when both sides print exactly `1 passed`, and it also runs the unlock socket pair. E2E (`scripts/linux-check.sh e2e`) adds steps for status while waiting, network, emergency block and unblock, pairing, and device/permission (no port exposed).
- **Mac checklist (owner; unverified as of S8):** ① Whether `getpeereid` still gives the uid after the peer has closed (`bridge-os` `the_peer_uid_survives_the_peer_closing`, `bridge-admin` `a_frame_written_and_closed_before_accept_is_still_read`). ② Refusal of a socket folder with an ACL added via `chmod +a` (`a_folder_with_an_extended_acl_is_refused`). ③ Whether a live socket with a full queue appears as `ECONNREFUSED`, so that it is not removed as a leftover socket (S6 ④, F4). Adjust the backlog or leftover-socket handling based on the result. ④ `sun_path` 104 bytes and the `$TMPDIR` path length. ⑤ The `cli-unclear` record and the `network`·`device permission` flow (`bridge-admin` `unclear_tests`, CLI). ⑥ macOS wording (data folder `~/Library/Application Support/AGETTALK`, firewall guidance).

**S9. Linux packaging and docs** (implementer; security wording reviewed by senior)
- Files: `installers/unix-bridge.sh`, `installers/linux/` (tar.gz, `.deb`, user unit), `docs/INSTALL.md`, ADR-0004 (keys, records, provider), the Unix section of `RECOVERY.md`, THREAT_MODEL T29~T31, A10 docs.
- [owner] actual installation.
- **Implementation notes (2026-12-04):** `scripts/package-linux.sh` (only dpkg-deb and tar; can be run directly on that machine. On Windows, `scripts/linux-check.sh package`), `installers/linux/agettalk-bridge.service.in`, `installers/linux/install.sh` (per account; refuses root; `--uninstall` deletes only the files it recorded), owner guide `docs/LINUX-ko.md` (including the checklist). Installation test `scripts/linux-check.sh pkg-test` (new container, `systemd-analyze verify`). To the unit in §5 above, I added `LimitCORE=0` and `SuccessExitStatus=0` (only 0 counts as success; 1·3·5·6·7·101 remain `failed` so the owner sees them). aarch64 is built directly on that machine (cross-build not supported and not verified). S7 review fixes included: a signal during the `recover` question immediately gives 1 (terminal restored); the key file is re-read on each attempt; the actual error (5) of the `unlock-keys` pre-check; `tcflush` in `restore_now`; the waiting lock (§2.5); core dumps turned off before the passphrase; ownership check of attached files (the user or root); echo restored on Ctrl-C in `unlock-keys`.

**S10. macOS GUI and packaging** (senior, [Mac needed])
- Files: `apps/desktop` (fonts, `launch.rs`, exit codes, data folder), `.app` bundling and ad-hoc signing, LaunchAgent, `installers/macos/` (dmg).
- [here] desktop: Windows regression tests only. Mac build and run are the owner's.
- **Implementation notes (2026-12-05, build and run on Mac NOT verified):** ① GUI: the data folder default is `bridge_admin::paths::default_data_dir()` (the folder label in the text uses each OS's `DATA_DIR`). Bridge is the `agettalk-bridge` next to the GUI (`Contents/MacOS` of the `.app`). On Unix the child is in its own process group (`process_group(0)`, so Bridge keeps running when the GUI is closed). Signal exit is 128+signal (`signal` in `launch.rs`). The retry for 740 and error 5 is Windows only. The Korean font on macOS is Apple SD Gothic Neo → AppleGothic → Arial Unicode. Because Bridge prompts for the keychain itself (the GUI does not unlock), no GUI change is needed. ② `admin-view`: startup refusals, unknown exits (`signal N`; 134=SIGABRT is an internal error), recovery guidance and firewall wording are split per OS, and the Windows strings are byte-identical. ③ Packaging: `installers/macos/build.sh` (`.app` + ad-hoc signing + `hdiutil` dmg; the icon comes from `icon-full.png` via `sips` and `iconutil`), `Info.plist.in`, LaunchAgent `io.initl.agettalk.bridge.plist.in` (Aqua, RunAtLoad, KeepAlive false, ExitTimeOut 30, Umask 077) and `launch-agent.sh install|uninstall|status` (does not delete data, records, keychain items, or logs). The old `installers/unix-bridge.sh` (for the unsupported notice) was deleted. The menu bar is deferred to D4. ④ Full-queue diagnostic `a_full_queue_on_this_mac` (ignored, output only). ⑤ Checks: `bridge-os`, `bridge-pty`, and `bridge-admin` pass clippy for `aarch64-apple-darwin`. Crates that use SQLCipher or ring and the GUI need the Apple SDK (a C compiler), so they could not be cross-checked; only code review was done. The owner's order and checklist are in section 12 of `docs/MACOS-ko.md`.

**S11. PTY Unix check (part of A7)** (implementer)
- Run the `bridge-pty` tests with bash and zsh. The daemon connection is in E2 scope, so it is not done here.
- [here] container (bash and zsh installed). [Mac needed] zsh.
- Implementation notes (2026-12-05): `tests/unix_shells.rs` (for each of bash and zsh: Korean input/output, exit code, size, `kill`, drop, SIGHUP ignored, leftover background jobs). The container uses `AGETTALK_PTY_REQUIRE_ZSH=1` so it fails if zsh is missing. Two defects found and fixed (`session/unix.rs`, `bridge_os::child`): ① portable-pty's `kill` sends SIGHUP to the pid only once, so a program that ignores SIGHUP survives even after `kill` and drop (confirmed by test) → if the wait thread (the only reaper, so no pid reuse risk) does not finish within 3 seconds (`KILL_GRACE`) after SIGHUP, SIGKILL is sent to that process group. ② If a leftover job holds the terminal, reads do not see EOF, so `Exited` never arrives (inferred; the test before the fix failed for another reason, so no reproduction is recorded) → Unix reads wait with `poll` in 100 ms steps (on macOS, where `poll` does not work on terminals, `select` is used), and the end is taken as when the child has exited and 250 ms pass quietly, or after 10 seconds or 1 MiB. The wait thread now sends the status first and then closes the writer and master (on all OSes. The read side receives the status only after output ends, so the event order is the same, and on Unix `Exited` does not wait even if closing the writer is blocked by the EOF write). Limit: a process that has left the process group (`setsid`) is not killed; only the terminal is lost.

**Dependencies**
- S0 → S1 → (S2 → S3 → S4 → S5) and (S6 → S8) in parallel.
- Then S7 (needs S2, S5, S6) → S9. S10 comes after S6 and S7. S11 can be done at any time after S0.
- Within bridge-storage, S2–S5 must proceed in order.
- Run only the tests for changed parts; run the full test suite once after all work is finished (owner rule).

**Linux verification environment on this PC (all after owner consent)**
1. **Before** turning on Docker Desktop, move Settings → Resources → Advanced → *Disk image location* to `D:\DockerData`. The default is `%LOCALAPPDATA%\Docker\wsl\disk\docker_data.vhdx` on C:.
2. Limit WSL memory (`.wslconfig`: `memory=3GB`, `processors=2`, `swapFile=D:\\wsl\\swap.vhdx`).
   - Note: `.wslconfig` itself is a small config file that must be placed in `C:\Users\<user>\`. The owner needs to confirm this is acceptable as an exception to the C: rule.
   - Docker Desktop's logs and settings also remain a little on C:.
3. The image is `rust:1.9x-slim-bookworm` plus gcc (about 1 GB).
   - Source: `D:\Project\prj_agettalk` mounted read-only.
   - `CARGO_HOME` and `CARGO_TARGET_DIR` are placed on a named volume (its location is inside the vhdx on D:).
   - Settings: `CARGO_BUILD_JOBS=2`, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`.
   - Expected disk use, including image, registry, and target, is 6–10 GB (all on D:). Delete the volumes when finished.
4. What can be done inside the container: create a second uid with `useradd` to actually run other-user tests.
   - What cannot be done: systemd user services (PID 1 is not systemd), Secret Service, real reboots and power loss.
5. Mac check: in the container, run `rustup target add aarch64-apple-darwin`, then `cargo check` and `clippy` on `bridge-os` (and bridge-admin, which has no C dependencies).
   - To check the whole workspace against Mac, zig must be used as the C compiler (optional, best effort).
   - Do not add the target on the Windows host, because rustup writes to C:.
   - Mac-only surfaces are kept to a minimum: Keychain, extended ACLs, MNT_LOCAL, confstr, fonts, .app/LaunchAgent. The rest is shared `cfg(unix)` code, so it is verified by the Linux tests.

---

## 5. Packaging

### Linux (headless, x86_64)
- Files:
  - `agettalk-<ver>-linux-x86_64.tar.gz`: `agettalk-bridge`, `agettalk-admin`, `agettalk-bridge.service`, `install.sh`, license.
  - `.deb` is made only with `dpkg-deb` (no new tool).
  - Marked as an unsigned development build.
- Install location: `~/.local/lib/agettalk/` or `/usr/lib/agettalk/` (deb). The unit is `~/.config/systemd/user/agettalk-bridge.service`.
- Unit contents:
  - `Type=simple`
  - `ExecStart=.../agettalk-bridge`
  - `UMask=0077`, `NoNewPrivileges=yes`
  - `KillSignal=SIGTERM`, `TimeoutStopSec=30`
  - `Restart=no` (so that repeated startup refusals do not loop), `LimitCORE=0`, `SuccessExitStatus=0` (S9)
  - `WantedBy=default.target`
- To start at boot, run `sudo loginctl enable-linger <user>` once.

**Owner Linux checklist**
1. Run `init-key`. Check that the key file is 0600 and that a short passphrase is refused.
2. Run `systemctl --user enable --now agettalk-bridge` and check that `status` shows waiting for unlock.
3. Enter a wrong passphrase into `unlock-keys` and check it is refused; enter the right one and check that startup proceeds.
4. Check `agettalk-admin status`, `pairing start/qr` (terminal QR), phone pairing, `network set` (same router), and `device permission … room.create on`.
5. Reboot and check that it returns to the waiting-for-unlock state.
6. Check the exit code of `systemctl --user stop`. Also check whether the locked state persists after saving and restarting.
7. Check that access to the admin socket and data folder from another account is refused.
8. Restore only the data folder from an old copy, and check that startup is refused and that `recover` shows it.
9. Loosen permissions such as `chmod g+r` and check that startup is refused.

### macOS (Apple Silicon arm64 first. Intel only needs the target added to the same script)
- Build directly on the Mac (`cargo build --release`).
- Bundle as `AGETTALK.app/Contents/MacOS/{agettalk-desktop, agettalk-bridge, agettalk-admin}`, `Info.plist`, and the icon, and ad-hoc sign with `codesign --force --deep -s -`.
- Make an unsigned `.dmg` with `hdiutil`. A `.pkg` is not needed.
- Developer ID signing and notarization (A8) are done at release time; until then, it is marked as an "unsigned development build."
- LaunchAgent `~/Library/LaunchAgents/io.initl.agettalk.bridge.plist`:
  - `ProgramArguments`: `/Applications/AGETTALK.app/Contents/MacOS/agettalk-bridge`
  - `RunAtLoad=true`, `KeepAlive=false`
  - `LimitLoadToSessionType=Aqua` (the logged-in session in which the keychain is open)
  - `ProcessType=Standard`, `ExitTimeOut=30`, `Umask=63`
  - Logs: `~/Library/Logs/AGETTALK/`
  - Install and remove with the script or with `launchctl bootstrap/bootout gui/$UID`.

**Owner macOS checklist**
1. Run the .app (if quarantine is present, `xattr -dr com.apple.quarantine`). Check that Korean fonts display.
2. In the GUI's "Start Bridge" (「Bridge 시작」), check whether the Keychain "Allow" (「허용」) prompt appears. Also check that startup is refused if it is denied.
3. Check that Bridge remains after closing the GUI (`agettalk-admin status`).
4. Install the LaunchAgent and check that it starts automatically after logging out and back in.
5. After rebuilding, check whether the Keychain prompt appears again, and record the result.
6. Check that running over SSH makes Keychain interaction impossible and is refused with `KeyLocked`.
7. Check pairing, emergency block, and exit codes.
8. If an extended ACL is added to the data folder (`chmod +a "everyone allow read" …`), check that startup is refused.
9. Run the zsh PTY test (`cargo test -p bridge-pty`).

---

## 6. Risks

**Places where Windows behavior may change**
- **R1. `record.rs` backend refactoring (S4).** If flush, ordering, or the `REG_BINARY` check changes subtly, rollback protection weakens.
  - Response: keep it as a separate slice aimed at zero behavior change; pass all existing tests unchanged; have a reviewer look at the diff separately. Do not move the decision logic.
- **R2. `libsqlite3-sys` condition change.** If the Windows branch changes, the DB cannot be opened.
  - Response: keep the Windows path byte-for-byte the same and only widen the condition. Rerun the storage tests on Windows.
- **R3. Public API changes.** The type of `AllowedProcess::user()`, the meaning of `StoreOptions.record_root`, and consolidation of the data-folder functions.
  - Response: pin the Windows values (`%LOCALAPPDATA%\AGETTALK`, `RECORD_ROOT`) with tests.
- **R4. Splitting wording constants (`admin-view/text.rs`).** Windows wording may change.
  - Response: keep the Windows strings unchanged on one cfg side and verify with the existing screen tests.
- **R5. Cargo.lock changes** (direct use of argon2, plus security-framework and libc added).
  - Response: update the `locked_versions` test and run cargo audit. The Windows build graph only adds argon2 (common code for protect).

**Security**
- **R6. Unix exit path.** If `std::process::exit` remains, memory corruption can occur because of SQLCipher atexit. If the signal-mask approach is used, child CLIs ignore SIGTERM.
  - Response: use `_exit` and a self-pipe, and confirm the child's signal mask with a test.
- **R7. File permissions.** If SQLite or `File::create` creates files as 0644, startup is refused (safe because it is fail-closed, but the feature is blocked).
  - Response: W6, W7, and `UMask`.
- **R8. Rollback detection is less effective than on Windows.** Whole-home backups and snapshots are common.
  - Response: do not overstate it in docs or on screen. State explicitly that detection covers only the case where "only the data folder is restored."
- **R9. macOS unsigned Keychain prompt.** Users get used to it and may press "Always allow" for any program.
  - Response: instruct users to check the program name shown in the prompt. Resolved after Developer ID signing (A8).
- **R10. Offline passphrase guessing on headless Linux.**
  - Response: Argon2id 64 MiB, minimum length, documentation.
- **R11. A same-uid sandbox (flatpak/snap) can connect to the admin socket.** There is no equivalent of Windows' AppContainer refusal.
  - Response: state it as a limit (`$XDG_RUNTIME_DIR/agettalk` is not exposed to flatpak by default).

**Verification and operations**
- **R12. Mac code cannot be run and verified.**
  - Response: minimize the Mac-only surface to a few `bridge-os` functions and the GUI/packaging, and run the aarch64-apple-darwin compile check in the container. Record it as "unverified" until the owner verifies it.
- **R13. Resources of this PC.** Docker data can fill C: and memory is short (4.5 GB free).
  - Response: move the disk location first, limit WSL to 3 GB, `-j2`, turn off debug info, and clean up volumes when finished.
- **R14. systemd version differences** (linger, user credentials).
  - Response: the default flow (D1) works on older systemd too. The TPM option is deferred to later.

**Related files:** `/D:/Project/prj_agettalk/crates/bridge-storage/src/{protect.rs,store.rs,record.rs,acl.rs,fsutil.rs,lib.rs}`, `/D:/Project/prj_agettalk/crates/bridge-admin/src/{process_token.rs,transport/mod.rs,transport/windows.rs}`, `/D:/Project/prj_agettalk/crates/bridge-daemon/src/{main.rs,exit.rs,config.rs,netif.rs,recover.rs,rooms/files.rs,admin/mod.rs}`, `/D:/Project/prj_agettalk/crates/bridge-security/src/safe_path.rs`, `/D:/Project/prj_agettalk/crates/bridge-pty/src/session.rs`, `/D:/Project/prj_agettalk/crates/admin-view/src/text.rs`, `/D:/Project/prj_agettalk/crates/bridge-admin-cli/src/{lib.rs,args.rs}`, `/D:/Project/prj_agettalk/apps/desktop/{Cargo.toml,src/main.rs,src/launch.rs,src/fonts.rs}`, `/D:/Project/prj_agettalk/third_party/libsqlite3-sys/{build.rs,AGETTALK_PATCH.md}`, `/D:/Project/prj_agettalk/installers/{unix-bridge.sh,linux/build.sh,macos/build.sh}`, `/D:/Project/prj_agettalk/docs/adr/0004-db-encryption-and-keys.md`, `/D:/Project/prj_agettalk/docs/RECOVERY.md`, `/D:/Project/prj_agettalk/docs/design/{admin-ipc-and-gui.md,storage-rollback-and-acl.md,gap-audit-2026-12-04.md}`

## 7. Agent browser on Linux and macOS (addendum, 2026-12-16)

The agent browser (all gates off, [agent-browser.md](agent-browser.md)) drives the system Microsoft Edge. On Linux it
looks only at `/opt/microsoft/msedge/msedge`, on macOS at `/Applications/Microsoft Edge.app`; which other Chromium
builds to accept is an **open owner decision**. The sandbox is never disabled (AppArmor note), a headless Linux host
has no headed mode, and the Unix launch code is not yet compiled or run. Details: agent-browser.md §10.
