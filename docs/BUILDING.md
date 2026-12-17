# Build guide

Step-by-step builds: Windows (Bridge `agettalk-bridge`, admin CLI `agettalk-admin`, desktop GUI
`agettalk-desktop`, and the per-user Inno Setup `.exe` installer built by `installers/windows/build.ps1`), Android (APK/AAB; release signing keys are
never in the repo and release packaging is blocked until you configure your own), and iOS (needs a Mac; see the iOS notes,
the iOS code has never been built). All builds produced from this repo are unsigned development builds unless the
maintainer signs them. Do not use development builds with real data.

Development builds are **unsigned** and must not be used with real data. Read [INSTALL.md](INSTALL.md) first for the test
environment variables and data folder rules.

## Common preparation

- Get the repository: `git clone https://github.com/Gm-Heo/agettalk.git`
- Rust stable (1.89 or later, `rustup`), Flutter stable
- All Rust dependencies are pinned by `Cargo.lock`. For a reproducible build, add `--locked`.

## Build scripts (installers, per OS)

All scripts read the version from `[workspace.package] version` in the root `Cargo.toml`, and write the results and `SHA256SUMS` to `dist/`
(ignored by `.gitignore`). `SHA256SUMS` is rebuilt every time from all `agettalk-*` files in `dist/`. `CARGO_TARGET_DIR`
(default `<repository>/target`), `TMP`/`TEMP`/`TMPDIR`, `PUB_CACHE` and `GRADLE_USER_HOME` follow the environment variables. **The first build
may download dependencies for cargo, pub, Gradle and CocoaPods** (the scripts themselves download nothing). No signing secrets
are in any script. Exit codes: 0 success, 2 not supported on this OS (shown as SKIP in the summary), anything else is a failure.

| Script | OS | Result (`dist/`) | Status |
|---|---|---|---|
| `installers/windows/build.ps1`, `build.bat` | Windows | `agettalk-bridge-<버전>-windows-x64-setup.exe` (Inno Setup, unsigned) | **Verified** (2026-12-03: build, ISCC and `--help` checked. Installer was not run) |
| `installers/android/build.ps1`, `build.sh` | Windows / macOS / Linux | If `android/key.properties` exists, `agettalk-mobile-<버전>-android.apk` (+ `-Aab` / `--aab`: `.aab`); otherwise `agettalk-mobile-<버전>-android-debug.apk` (debug key, do not distribute) | Not verified |
| `installers/ios/build.sh` | macOS only | Default: `agettalk-mobile-<버전>-ios-unsigned.xcarchive.tar.gz` (no signature). `--signed`: `agettalk-mobile-<버전>-ios.ipa` (Xcode team settings) | Not verified (the iOS code has never been built) |
| `installers/macos/build.sh` | macOS only | `AGETTALK.app` (admin GUI, Bridge, admin CLI, icon, LaunchAgent script, ad-hoc signature) and `agettalk-bridge-<버전>-macos-<arch>.dmg` (unsigned). `--allow-unsupported` is ignored | **Not verified** (never run on a Mac, [MACOS-ko.md](MACOS-ko.md)) |
| `scripts/package-linux.sh` (`installers/linux/build.sh` calls this) | Linux only (on Windows, use `scripts/linux-check.sh package` inside Docker) | `agettalk-bridge-<버전>-linux-<x64|arm64>.tar.gz`, `agettalk-bridge_<버전>_<amd64|arm64>.deb`, `SHA256SUMS` (unsigned) | Only x86_64 verified (2026-12-04, Debian 12 in Docker: build, install/uninstall test `pkg-test`, `systemd-analyze verify`). aarch64 is built directly on that device (not verified) |
| `scripts/build-all.ps1`, `build-all.bat` | Windows | windows → android; iOS is SKIP | Only the windows step verified |
| `scripts/build-all.sh` | macOS / Linux | OS script → android → (on macOS) iOS | Not verified (`bash -n` only) |

- Options: `build-all.ps1 -Only windows,android -SkipTests -Offline`, `build-all.sh --only desktop,android,ios --skip-tests --offline
  [--allow-unsupported]`. By default they run quick checks (`agettalk-admin --help`, `flutter analyze`), and do not run the slow `cargo test`
  (for tests, see the "Tests" section below). At the end they show an OK/SKIP/FAIL summary per step, the output folder and `SHA256SUMS`.
- `--offline` / `-Offline`: cargo (`CARGO_NET_OFFLINE=true`) and `flutter pub get --offline`. `flutter build` has no way to pass Gradle's `--offline`,
  so if the Gradle cache is empty it may use the network.
- **macOS:** `installers/macos/build.sh` creates `.app` and `.dmg`, but it has never been run on a Mac (the first build is the first compile; for order and the checklist, see [MACOS-ko.md](MACOS-ko.md)).
  **Linux:** `installers/linux/build.sh` creates a tar.gz and a .deb through `scripts/package-linux.sh`.
- **Android signing:** the release build type has no signing config, and `requireReleaseSigning` blocks it (see "Android" below). The version in the file name is the
  Cargo version; the app's own version is `version` in `pubspec.yaml` (the scripts show both).

## Windows

Requirements: Windows 10/11 x64, Rust stable + MSVC Build Tools (C++ desktop development workload). OpenSSL, perl and nasm are not needed
(SQLCipher is compiled with libtomcrypt and only needs a C compiler; the first build takes about 1 minute).

### Bridge and admin CLI

```powershell
cargo build --release --locked -p bridge-daemon -p bridge-admin-cli
# Result: target\release\agettalk-bridge.exe, target\release\agettalk-admin.exe
```

- Always build the release files for distribution from scratch with this dedicated release build. The `target` files left by `cargo test` may contain `test-hooks`,
  so do not distribute them. Check: the output of `cargo tree -p bridge-daemon -e normal,build,features`
  must not contain `test-hooks`.
- The default `cargo build --workspace` excludes the GUI.
- Before running in the real data location, read [RECOVERY.md](RECOVERY.md).

### Admin GUI

```powershell
cargo build --release --locked -p agettalk-desktop
# Result: target\release\agettalk-desktop.exe
```

egui is heavy, so the first build takes a long time.

### Windows installer (`installers/windows`)

Requirements: the Rust tools above and [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`ISCC.exe`, default location
`C:\Program Files (x86)\Inno Setup 6`). WiX and MSI are not used, so the result is an `.exe` installer.

- `installers/windows/agettalk.iss`: the Inno Setup script. The AppId is a fixed GUID and must not be changed.
  Upgrade and uninstall find the installation by this value.
- `installers/windows/build.ps1`: ① builds the three executables with `cargo build --release --locked` into `CARGO_TARGET_DIR` (or `target` if unset), and checks that `test-hooks` is not in `cargo tree`
  ② quick check `agettalk-admin --help` (skipped with `-SkipTests`; Bridge and GUI are not run) ③ runs `ISCC`
  ④ writes `SHA256SUMS` for every `agettalk-*` in the output folder.
  The version is read from `[workspace.package] version` in the root `Cargo.toml`.
- `installers/windows/build.bat`: a wrapper for double-clicking. It passes its arguments to `build.ps1` as they are, and on failure it stops and returns the exit code.

```powershell
# Output: dist\agettalk-bridge-<버전>-windows-x64-setup.exe, dist\SHA256SUMS (dist/ is ignored by .gitignore)
$env:CARGO_TARGET_DIR = '<빌드 폴더>'    # optional. If unset, <repository>\target
$env:CARGO_NET_OFFLINE = 'true'          # optional. Stops cargo from downloading (the needed crates must already exist)
installers\windows\build.bat
# Or: powershell -NoProfile -ExecutionPolicy Bypass -File installers\windows\build.ps1 [-OutDir <폴더>]
#       [-Iscc <path to ISCC.exe>] [-SkipCargoBuild] [-SkipTests]
```

cargo and ISCC use the `TMP`/`TEMP` of the calling environment as their temp folder. With the same input, the same installer (the same SHA-256) was produced.

Installer behavior:

- **Install for the current user only** (`PrivilegesRequired=lowest`): no administrator rights, no Windows service, no driver. Default location
  `%LOCALAPPDATA%\Programs\agettalk`. Installing into the data folder (`%LOCALAPPDATA%\AGETTALK`) or inside or around it is refused.
- Installs: `agettalk-bridge.exe`, `agettalk-admin.exe`, `agettalk-desktop.exe`, `agettalk-vm-helper.exe` (only copied: the GUI's
  "데스크톱 VM" screen installs it as a service under `%ProgramFiles%` with one administrator prompt, and only if its SHA-256
  matches the one `build.ps1` built into the GUI; a GUI from a plain `cargo build` cannot install it), `README.md`, licenses
  (`LICENSE-MIT`, `LICENSE-APACHE`, `THIRD_PARTY.md`, the LICENSE files under `third_party\*` and the oracledb `NOTICE.txt`),
  `docs\INSTALL.md`, `RECOVERY.md`, `NETWORK.md`, and the Korean guide `AFTER-INSTALL-ko.txt`. There is no icon (`.ico`) yet, so the default icon is used
  (the G8 step of the GUI design).
- Start menu `agettalk` folder: admin GUI, Bridge (console), install guide, uninstall. A desktop shortcut is optional and off by default.
- **The installer does not change firewall, ports, router or Windows security settings.** A firewall rule is created only when, in the PC admin app, you turn on same-network or internet access,
  enter the confirmation word, and accept UAC once (the only thing elevated is Windows' `netsh.exe`).
  On uninstall, that rule is removed if it exists. Router port forwarding is done by you.
  For details, see [NETWORK.md](NETWORK.md).
- **The installer does not turn on start-at-login.** The PC admin app's checkbox (optional) creates a per-user `HKCU\...\Run` value, and uninstall removes that value (and the WER exclusion value).
  The tray icon is built into the admin app
  (see "Platform run forms" in [INSTALL.md](INSTALL.md)).
- Before installing or uninstalling, if `agettalk-bridge`, `agettalk-desktop` or `agettalk-admin` is running, it does not proceed and asks you to close them
  (checked with WMI). The Bridge has no named mutex (its single-instance lock is `bridge.lock` in the data folder), so `AppMutex`
  is not used, and closing the console window is not a safe shutdown, so the installer does not shut it down for you either (`CloseApplications=no`).
- **Uninstall removes only the installed files and shortcuts.** It does not remove the data folder or `HKCU\Software\AGETTALK` (devices, keys, audit records, rollback
  records).
  To delete the data on purpose, **before uninstalling**, follow "Start over from scratch" in [RECOVERY.md](RECOVERY.md) (FORGET in `agettalk-bridge recover`).
- **It is not signed** (shown in the install guide as "unsigned development build (no signature)"). Signing is done separately with the owner's certificate
  (section 5 of [RELEASING.md](RELEASING.md)).
- DLL loading: the install folder is under the user profile, writable only by the current user, and the installer does not place DLLs next to the executables.
  It is safest to run a downloaded installer from a folder that contains no other DLLs.

On macOS, the `.app` is copied to `/Applications`, and start at login is set up with `launch-agent.sh install` (LaunchAgent) inside the app; install and uninstall do not delete data, rollback records or Keychain items ([MACOS-ko.md](MACOS-ko.md), not verified). Linux produces a tar.gz (per-account `install.sh`, into `~/.local` without root) and a .deb (`/usr/lib/agettalk`, user units in `/usr/lib/systemd/user`, not enabled for any account); install, update and uninstall do not delete data or key files. For the order, see [LINUX-ko.md](LINUX-ko.md).

### Tests

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace       # Requires the test-setup environment variables in INSTALL.md ("Test settings")
```

## Android

Requirements: Flutter stable, Android SDK (the version Flutter recommends), JDK. Gradle uses the wrapper in the repository.

```sh
cd apps/mobile
flutter pub get
flutter analyze
flutter test
flutter build apk --debug                 # Debug APK for development (signed with the debug key, do not distribute)
cd android && ./gradlew :app:testDebugUnitTest      # Windows: gradlew.bat
```

### Release APK/AAB

```sh
cd apps/mobile
flutter build apk --release
flutter build appbundle --release
```

**Signing keys are not in the repository.** The release build type has no signing config on purpose; if it is not set,
the `requireReleaseSigning` task stops packaging. Do not make a release with the debug key. To sign, the owner keeps their own
keystore outside the repository and configures **only locally** `android/key.properties` (ignored by `.gitignore`) and the
`signingConfig` in `app/build.gradle.kts`. Do not commit the keystore, passwords or `key.properties`. Play app signing and store distribution
require the owner's account and approval ([RELEASING.md](RELEASING.md)).

The package name is `io.initl.agettalk`. Ownership of the identifier and the store account must be confirmed before distribution.

Verification on a real device (hardware-key mTLS, biometric authentication) has not been done yet.

## iOS

**A Mac and Xcode are required.** The iOS code was written without a compiler and has **never been built.** The items to check on a Mac and the expected results are in
[apps/mobile/ios/AGETTALK_IOS_NOTES.md](../apps/mobile/ios/AGETTALK_IOS_NOTES.md).

```sh
cd apps/mobile
flutter pub get
flutter build ios --debug --no-codesign      # Check for compile errors
cd ios
xcodebuild test -workspace Runner.xcworkspace -scheme Runner \
  -destination 'platform=iOS Simulator,name=iPhone 15' -only-testing:RunnerTests
```

- The simulator has no Secure Enclave, so it is normal for key generation to end with `key.not_hardware_backed`.
- Signing (development team, provisioning profile, certificate) is set locally in Xcode by the owner. Do not put certificates, `.p12`, `.mobileprovision`,
  or `.p8` keys in the repository (`.gitignore` blocks them).
- Do not distribute to iOS until the items in these notes have been checked on a Mac.
