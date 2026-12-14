# Release procedure

Releases are published as GitHub Releases at https://github.com/Gm-Heo/agettalk/releases. Steps:
bump versions, update `CHANGELOG.md`, build artifacts from a clean release build, write a SHA-256 `SHA256SUMS` file, sign
(optional until the owner provides keys), create a `v<version>` release and upload, then keep the asset
names stable (the official homepage, maintained separately, links to them). Signing keys are never in the repo; code signing and
app-store signing need the owner's keys and explicit approval. No CI job publishes anything. Nothing has been released yet.

There are no public releases yet. This document is the procedure to follow when creating the first release. Before going public,
check all the blocking conditions in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md), including the independent security review.

## Principles

- Downloads are provided **only** from **GitHub Releases** (<https://github.com/Gm-Heo/agettalk/releases>).
- **Signing keys, keystores, certificates, and passwords are not stored in the repository.** Code signing (Windows Authenticode, macOS Developer
  ID and notarization) and store signing (Play, App Store) require the owner's keys and explicit approval. Builds that are not signed
  are marked `signed: false` and disclosed as an "unsigned development build".
- No automatic publishing CI is created. Releases are published manually by a person.
- Platform verification that was not run is not recorded as passed.

## 1. Bump versions

- Rust: the `[workspace.package] version` in the root `Cargo.toml` (all crates inherit it). Update `Cargo.lock`.
- Mobile: `version: x.y.z+build-number` in `apps/mobile/pubspec.yaml` (Android versionName/versionCode, iOS version).
- Versions use the format `x.y.z` or `x.y.z-pre.1` (semver, without a leading `v`). The official homepage builds its links on this format.

## 2. Changelog

Move `Unreleased` in [CHANGELOG.md](../CHANGELOG.md) to `## [x.y.z] - YYYY-MM-DD` and create a new `Unreleased`. Known
limitations and unverified items are not hidden.

## 3. Build artifacts

Create them from a clean checkout with the dedicated release build ([BUILDING.md](BUILDING.md)). Do not ship the `target` files left after
`cargo test`.

```powershell
cargo build --release --locked -p bridge-daemon -p bridge-admin-cli -p agettalk-desktop
cargo tree -p bridge-daemon -e normal,build,features    # confirm no test-hooks
```

The Windows installer (Inno Setup `.exe`) is produced by `installers/windows/build.ps1`, which in one run does the build above, the `test-hooks` check, `ISCC`,
and records `SHA256SUMS` ([BUILDING.md](BUILDING.md), "Windows installer" section). The output is placed in `dist\`.

### Expected asset names

Pattern: `agettalk-bridge-<version>-<os>-<arch>.<extension>`. `<os>` is `windows`/`macos`/`linux`, `<arch>` is `x64`/`arm64`.
The download cards on the official homepage (managed in a separate repository) link to these assets, so do not change the naming rule; keep it stable. The cards look for the combinations below.

| Card | os / arch | Example file name |
|---|---|---|
| Windows | `windows` / `x64` | `agettalk-bridge-0.1.0-windows-x64-setup.exe` (Inno Setup `.exe` installer, `installers/windows/build.ps1`) |
| macOS Apple Silicon | `macos` / `arm64` | `agettalk-bridge-0.1.0-macos-arm64.dmg` |
| macOS Intel | `macos` / `x64` | `agettalk-bridge-0.1.0-macos-x64.dmg` |
| Linux x86_64 | `linux` / `x64` | `agettalk-bridge-0.1.0-linux-x64.tar.gz` |
| Linux aarch64 | `linux` / `arm64` | `agettalk-bridge-0.1.0-linux-arm64.tar.gz` |

The Bridge currently starts only on Windows, so the first release may contain only Windows assets. Cards without an asset keep showing "coming soon" (출시 예정).
Match the extension to the actual build output. If you upload mobile app files (`.apk`, `.aab`),
use the same format, e.g. `agettalk-mobile-<version>-android.apk`, but there is no homepage card for them yet.

The checksum file is one per release: `SHA256SUMS`.

## 4. Checksums

```powershell
# Windows PowerShell: record lowercase hashes and file names in the form "hash  file"
Get-ChildItem agettalk-* | ForEach-Object { "{0}  {1}" -f (Get-FileHash $_ -Algorithm SHA256).Hash.ToLower(), $_.Name } | Set-Content -Encoding ascii SHA256SUMS
```

```sh
# macOS / Linux
sha256sum agettalk-* > SHA256SUMS      # macOS: shasum -a 256 agettalk-* > SHA256SUMS
```

Also record the size in bytes (`(Get-Item 파일).Length` / `stat -c%s 파일`). Compute the hash and size from the **exact file** you upload,
and after uploading, download it again to confirm they match.

## 5. Signing (owner task)

| Target | Method | Notes |
|---|---|---|
| Windows | Authenticode (`signtool`) | Requires the owner's code-signing certificate. Compute the hash **after** signing |
| macOS | Developer ID signing and notarization | Requires the owner's Apple Developer account. Compute the hash after signing and notarization |
| Android | Owner's upload/app signing key | See the Android section of `docs/BUILDING.md` |
| iOS | Xcode signing, App Store Connect | Requires a Mac and the owner's account. Do not distribute while unverified |
| Checksum | (optional) sign `SHA256SUMS` separately with GPG etc. | If signed, record the public key fingerprint in the release notes and README |

Keys are not exposed in the repository or CI logs. If signing was not possible, publish as unsigned and leave `signed: false`.

### Encryption export regulations (stores)

The mobile app uses encryption but is judged to be exempt (code as of 2026-12-03).

- iOS: TLS 1.3, mTLS, and Secure Enclave signing are all handled by Apple OS features (`Network.framework`, `Security`),
  and no custom or non-OS cipher algorithm or crypto library is included. The Dart `crypto` package only uses SHA-256 hashing.
  So `ITSAppUsesNonExemptEncryption = false` is set in `apps/mobile/ios/Runner/Info.plist`, and in App Store Connect
  no export compliance document is uploaded.
- Android: Handled as US export-law agreement during app creation in Play Console. There is no separate document.
- Re-judgment is needed if: a crypto library such as OpenSSL, BoringSSL, libsodium, or SQLCipher is added directly to the mobile app, or
  a custom or non-standard cipher algorithm is added. In that case, reconsider the key values and prepare the required documents.

## 6. Create a GitHub release

1. Create the tag `v<version>` on the commit (e.g. `v0.1.0`). The tag name must match the download URL rule of the official homepage.
2. Create the release on GitHub and upload the assets and `SHA256SUMS`. Before formal verification is complete, mark it as **Pre-release**.
3. In the release notes, write a summary of changes, known limitations, and whether it is signed.

## 7. Official homepage

The official homepage is managed separately outside this repository. After uploading a release in this repository, update the homepage's download information in its repository. Do not write fake URLs, hashes, or sizes; use only the same values as `SHA256SUMS`.

## CI

`.github/workflows/ci.yml` runs **only manually (`workflow_dispatch`)** (owner decision of 2026-12-03: tests run on the owner's PC). It only builds and tests,
with no secrets and no publishing. The 2026-12-03 run did not pass: the Windows runner has administrator rights, so the management-channel test that needs normal user rights failed, and
because the Flutter version was not pinned, `flutter analyze` failed with a new deprecation notice.

