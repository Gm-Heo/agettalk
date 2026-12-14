# Installation and development environment

> There is no public release at the moment. Below is how to build for development. Development builds are **unsigned** and are not official release artifacts.
>
> **This development build must not be used with real data.** It rejects a restored repository, but the recovery command (Phase 4) does not exist yet. Old development repositories of generation 2 or later cannot be opened. For details, see [RECOVERY.md](RECOVERY.md).

## Required tools
- Rust stable (rustup); on Windows, MSVC Build Tools
- Flutter stable (mobile), Android SDK / Xcode

## Bridge
```sh
cargo build --workspace
cargo test --workspace
```

**Do not run `cargo run -p bridge-daemon` until Phase 4 is finished.** By default it uses the real data directory (`%LOCALAPPDATA%\AGETTALK`). Even if you specify another folder with `--data-dir`, the rollback record stays at the real location (`HKCU\Software\AGETTALK\Bridge\Rollback`). Check the behavior with the tests below.


- The Bridge **starts on Windows and Linux.** Linux runs with a password key file and a systemd user service; for the install and operation order, see [LINUX-ko.md](LINUX-ko.md) (confirmation on real hardware is by the owner). macOS has Keychain keys and the `.app` / LaunchAgent implemented, but it has not been built or run on a Mac (not verified, [MACOS-ko.md](MACOS-ko.md)).
- Requires Rust 1.89 or later. On Windows, SQLCipher is compiled together with libtomcrypt, so MSVC Build Tools are required (the first build takes about 1 minute). OpenSSL, perl and nasm are not needed. Builds on other OSes have not been checked.
- The data directory must be on a local fixed NTFS drive, and must not be accessible to other users. If it is not safe, startup is refused without changing permissions. New folders are created so that only the current user, SYSTEM and Administrators can access them. Folders under `D:\Project` can be changed by other users, so they are rejected. Do not test external connections with a program run from there.
- The last commit is also recorded at `HKCU\Software\AGETTALK\Bridge\Rollback`. Only the program to be released writes to this location, and there is no option to change it. If the record location is missing or wrong, startup is refused.

### Test settings

The test folders are specified with two environment variables. `cargo test --workspace` also runs `bridge-admin`, so **both are required.** **Neither has a default.** If they are not set or are unsafe, the tests fail. The tests do not switch automatically to the C drive or a temp directory.

| Environment variable | Used by | Condition |
|---|---|---|
| `AGETTALK_TEST_ROOT` | `bridge-storage`, `bridge-daemon` | A folder directly under the root of a local fixed NTFS drive that is not the system drive. Other users must not be able to change it; if it does not exist, the tests create it |
| `AGETTALK_ADMIN_TEST_ROOT` | `bridge-admin` | A **pre-created** safe folder on the D drive |

This project's `.work/env.sh` already sets both values (`. .work/env.sh` in Git Bash). To set them yourself, do as follows.

```sh
export AGETTALK_TEST_ROOT='D:\agettalk-tests'   # Git Bash
export AGETTALK_ADMIN_TEST_ROOT='D:\agettalk-admin-tests'   # pre-created folder
cargo test -p bridge-storage -p bridge-daemon   # or cargo test --workspace (includes bridge-admin)
```

- **The system drive is rejected.** This is checked before any folder is created: the system drive is asked from Windows and the volumes are also compared, so even if another drive letter is attached to the system volume, or a system-drive folder is linked with `subst`, it is rejected. The repository's path check also rejects another `subst` drive, and junctions, links and mounted folders in the middle of the path, and creates nothing inside them. **Cases it cannot detect:** another partition on the same disk as the system drive, and a virtual disk (VHD) made from a file on the system drive. Real `subst` and mounted folders were not tested; the volume comparison was tested with preset values and this PC's actual drives. This explanation does not apply to the checks in `bridge-admin`.

- Specify a folder directly under the root of a local fixed NTFS drive. If the folder does not exist, the tests create it with permissions that other users cannot access. Folders that other users can change (for example, under `D:\Project` on this PC), the system temp directory, and paths that go through links or junctions are rejected. A path that contains a folder named `AGETTALK` is also rejected.
- Each test uses a randomly named folder and registry key (`HKCU\Software\AGETTALK-Test-<random 32-digit hex>`), and when it finishes it deletes **only that exact name**. It does not use the real data (`%LOCALAPPDATA%\AGETTALK`) or `HKCU\Software\AGETTALK`. For tests that use a separate process, the folder is passed explicitly.
- If a test is forcibly terminated, its folders and keys may remain. Other tests do not guess and delete them. Check that no test is running, then delete manually only those whose names exactly match the format above.
- This setup and the helper (`bridge-storage/src/test_support.rs`) exist only in `test-hooks` and are not included in the release build.
- Some tests in other crates (for example, the path tests in `bridge-security`) still use `TEMP`. They do not open the repository, but if you do not want to use the C drive, set `TEMP` and `TMP` to another drive as well (`.work/env.sh` does this).
- The `bridge-daemon` tests run actual processes to verify normal exit, forced exit, panic, startup failure and Ctrl-C. These processes also write only to the test folder and test keys, and the tests only terminate processes they started themselves.

### Phones on the same network (optional)

By default the Bridge only accepts connections within this PC (127.0.0.1). To use a phone on home Wi-Fi, turn it on in the [Network] (「네트워크」) screen of the admin GUI, choose this PC's private address, save, and then restart the Bridge. A phone outside the router (on the internet) is enabled with "Internet access" (「인터넷 접속」) and "External address" (「외부 주소」) (public IP or DDNS name) on the same screen (owner decision of 2026-12-08, off by default). Port forwarding on the router is done by the owner, and the actual external connection test is also done by the owner.

**Windows firewall:** The installer and Bridge startup do not change the firewall. When you turn on access on the [Network] screen (or with `agettalk-admin network set`), enter the confirmation word and save, Windows asks for administrator permission **once**, only for Windows' `netsh.exe` (in the system folder), and creates a narrow allow rule `AGETTALK-Bridge` (only agettalk-bridge.exe, TCP, only the service and pairing ports, only private and domain networks). Programs in this install folder are not run as administrator. When you turn access off or change the port, the rule is deleted or changed, and the **uninstaller** also asks for administrator permission to delete the rule if it exists. If Windows marks the home network as "Public", the rule does not apply and the phone cannot connect; change that network to "Private" ("Public" is not allowed). If you declined, press [Reapply firewall rules…] (「방화벽 규칙 다시 맞추기…」), or run the `netsh` commands in the "Windows firewall" section of [NETWORK.md](NETWORK.md) directly in an administrator command prompt. To delete the rule manually, run `netsh advfirewall firewall delete rule name=AGETTALK-Bridge dir=in`. The uninstaller also removes the one value `agettalk-bridge.exe` that the Bridge writes at startup to this user's Windows Error Reporting exclusion list (`HKCU\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications`). It does not change router settings. For detailed conditions and limits, see [NETWORK.md](NETWORK.md).

## Mobile
```sh
cd apps/mobile && flutter pub get && flutter test && flutter run
```

## Run forms per platform (plan)
- Windows: starting at login is **optional** (implemented 2026-12-08, B1). The "Start Bridge at login" (「로그인하면 Bridge 시작」) checkbox on the admin GUI's [Activity and retention] (「활동·보관」) screen writes the value `AGETTALK Bridge` (the `agettalk-bridge.exe` in the install folder) to the current user's `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, and turning it off deletes it. It is not a service, requires no administrator rights, and stores no password. The Bridge does not start before login, and if the PC goes to sleep or hibernates, or the laptop lid is closed, the Bridge also stops (to use it from a phone, turn off sleep in the power settings). **The uninstaller deletes this value.** The admin GUI keeps an icon in the notification area (tray) (2026-12-08, B2): closing the window hides it to the tray, and a left-click on the icon or the menu item [Open admin window] (「관리 창 열기」) reopens it. The only way to end the admin window is the tray menu item [Exit admin window] (「관리 창 끝내기」), and the Bridge keeps running. The icon and tooltip show the Bridge state (running / not connected or shutting down (gray) / emergency blocked (white ■)) and pending pairing requests (orange ▲). The menu item [Emergency block remote access…] (「원격 접속 긴급 차단…」) only opens the window and does not send a block (blocking is done with the window's button or Ctrl+Shift+L). If the icon cannot be created, closing the window ends the program as before. No notification pop-ups (toasts) are shown.
- macOS (implemented, S10, not verified): in the admin GUI of `AGETTALK.app`, "Start Bridge" (「Bridge 시작」); start at login uses the LaunchAgent (`launch-agent.sh install`). The menu bar icon is deferred (D4). [MACOS-ko.md](MACOS-ko.md).
- Linux (implemented, S9): `systemctl --user enable --now agettalk-bridge`, then `agettalk-admin unlock-keys` over SSH; manage with `agettalk-admin ...`. For start at boot, use `loginctl enable-linger`. No GUI or tray. [LINUX-ko.md](LINUX-ko.md).
