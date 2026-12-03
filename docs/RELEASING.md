# 릴리스 절차

**English summary.** Releases are published as GitHub Releases at https://github.com/Gm-Heo/agettalk/releases. Steps:
bump versions, update `CHANGELOG.md`, build artifacts from a clean release build, write a SHA-256 `SHA256SUMS` file, sign
(optional until the owner provides keys), create a `v<version>` release and upload, then keep the asset
names stable (the official homepage, maintained separately, links to them). Signing keys are never in the repo; code signing and
app-store signing need the owner's keys and explicit approval. No CI job publishes anything. Nothing has been released yet.

현재 공개 릴리스는 없습니다. 이 문서는 첫 릴리스를 만들 때 따를 절차입니다. 공개 전에는
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)의 차단 조건(독립 보안 검토 포함)을 모두 확인하세요.

## 원칙

- 다운로드는 **GitHub Releases**(<https://github.com/Gm-Heo/agettalk/releases>)에서만 제공합니다.
- **서명 키, 키스토어, 인증서, 비밀번호는 저장소에 두지 않습니다.** 코드 서명(Windows Authenticode, macOS Developer
  ID와 공증)과 스토어 서명(Play, App Store)은 소유자의 키와 명시적 승인이 필요합니다. 서명하지 않은 빌드는
  `signed: false`로 표시하고 "미서명 개발 빌드"라고 밝힙니다.
- 자동 게시 CI는 만들지 않습니다. 릴리스 게시는 사람이 수동으로 합니다.
- 실행하지 않은 플랫폼 검증은 통과로 적지 않습니다.

## 1. 버전 올리기

- Rust: 루트 `Cargo.toml`의 `[workspace.package] version`(모든 crate가 상속). `Cargo.lock`을 갱신합니다.
- 모바일: `apps/mobile/pubspec.yaml`의 `version: x.y.z+빌드번호`(Android versionName/versionCode, iOS 버전).
- 버전은 `x.y.z` 또는 `x.y.z-pre.1` 형식(semver, 앞에 `v` 없이)입니다. 공식 홈페이지가 이 형식을 전제로 링크를 만듭니다.

## 2. 변경 이력

[CHANGELOG.md](../CHANGELOG.md)의 `Unreleased`를 `## [x.y.z] - YYYY-MM-DD`로 옮기고 새 `Unreleased`를 만듭니다. 알려진
한계와 미검증 항목을 숨기지 않습니다.

## 3. 산출물 빌드

깨끗한 체크아웃에서 전용 출시 빌드로 만듭니다([BUILDING.md](BUILDING.md)). `cargo test` 뒤에 남은 `target` 파일을
배포하지 않습니다.

```powershell
cargo build --release --locked -p bridge-daemon -p bridge-admin-cli -p agettalk-desktop
cargo tree -p bridge-daemon -e normal,build,features    # test-hooks 없음 확인
```

Windows 설치 프로그램(Inno Setup `.exe`)은 `installers/windows/build.ps1`이 위 빌드, `test-hooks` 확인, `ISCC`,
`SHA256SUMS` 기록을 한 번에 합니다([BUILDING.md](BUILDING.md)의 "Windows 설치 파일"). 결과는 `dist\`에 생깁니다.

### 기대하는 자산 이름

패턴: `agettalk-bridge-<버전>-<os>-<arch>.<확장자>`. `<os>`는 `windows`/`macos`/`linux`, `<arch>`는 `x64`/`arm64`
공식 홈페이지(별도 저장소에서 관리)의 다운로드 카드가 이 자산을 링크하므로 이름 규칙은 바꾸지 말고 안정적으로 유지해야 합니다. 카드는 아래 조합을 찾습니다.

| 카드 | os / arch | 예시 파일 이름 |
|---|---|---|
| Windows | `windows` / `x64` | `agettalk-bridge-0.1.0-windows-x64-setup.exe` (Inno Setup `.exe` 설치 프로그램, `installers/windows/build.ps1`) |
| macOS Apple Silicon | `macos` / `arm64` | `agettalk-bridge-0.1.0-macos-arm64.dmg` |
| macOS Intel | `macos` / `x64` | `agettalk-bridge-0.1.0-macos-x64.dmg` |
| Linux x86_64 | `linux` / `x64` | `agettalk-bridge-0.1.0-linux-x64.tar.gz` |
| Linux aarch64 | `linux` / `arm64` | `agettalk-bridge-0.1.0-linux-arm64.tar.gz` |

현재 Bridge는 Windows에서만 시작되므로 첫 릴리스에는 Windows 자산만 있을 수 있습니다. 없는 카드는 계속 "출시 예정"으로
남깁니다. 확장자는 실제 산출물에 맞춥니다. 모바일 앱 파일(`.apk`, `.aab`)을
올린다면 `agettalk-mobile-<버전>-android.apk`처럼 같은 형식을 쓰되 홈페이지 카드는 아직 없습니다.

체크섬 파일은 릴리스마다 하나: `SHA256SUMS`.

## 4. 체크섬

```powershell
# Windows PowerShell: 소문자 해시와 파일 이름을 "해시  파일" 형식으로 기록
Get-ChildItem agettalk-* | ForEach-Object { "{0}  {1}" -f (Get-FileHash $_ -Algorithm SHA256).Hash.ToLower(), $_.Name } | Set-Content -Encoding ascii SHA256SUMS
```

```sh
# macOS / Linux
sha256sum agettalk-* > SHA256SUMS      # macOS: shasum -a 256 agettalk-* > SHA256SUMS
```

크기(바이트)도 기록합니다(`(Get-Item 파일).Length` / `stat -c%s 파일`). 해시와 크기는 올리는 **바로 그 파일**에서
계산하며, 올린 뒤 다시 내려받아 일치하는지 확인합니다.

## 5. 서명 (소유자 작업)

| 대상 | 방법 | 비고 |
|---|---|---|
| Windows | Authenticode(`signtool`) | 소유자의 코드 서명 인증서 필요. 서명 **후** 해시를 계산 |
| macOS | Developer ID 서명과 공증 | 소유자의 Apple Developer 계정 필요. 서명과 공증 후 해시 계산 |
| Android | 소유자의 업로드/앱 서명 키 | `docs/BUILDING.md`의 Android 절 참고 |
| iOS | Xcode 서명, App Store Connect | Mac과 소유자의 계정 필요. 미검증 상태에서는 배포하지 않음 |
| 체크섬 | (선택) GPG 등으로 `SHA256SUMS` 분리 서명 | 서명하면 공개 키 지문을 릴리스 노트와 README에 적음 |

키는 저장소와 CI 로그에 노출하지 않습니다. 서명하지 못했다면 그대로 미서명으로 게시하고 `signed: false`로 둡니다.

### 암호화 수출 규정 (스토어)

모바일 앱은 암호화를 쓰지만 면제 대상으로 판단합니다(2026-12-03 기준 코드).

- iOS: TLS 1.3, mTLS, Secure Enclave 서명을 모두 Apple OS 기능(`Network.framework`, `Security`)으로 처리하고,
  자체 암호 알고리즘이나 OS 밖의 암호 라이브러리를 넣지 않습니다. Dart 쪽 `crypto` 패키지는 SHA-256 해시만 씁니다.
  그래서 `apps/mobile/ios/Runner/Info.plist`에 `ITSAppUsesNonExemptEncryption = false`를 두고, App Store Connect에
  수출 규정 문서를 올리지 않습니다.
- Android: Play Console 앱 생성 때 미국 수출법 동의로 처리합니다. 별도 문서는 없습니다.
- 다시 판단해야 하는 경우: 모바일 앱에 OpenSSL, BoringSSL, libsodium, SQLCipher 같은 암호 라이브러리를 직접 넣거나,
  자체 또는 비표준 암호 알고리즘을 추가할 때입니다. 이때는 키 값을 다시 정하고 필요한 문서를 준비합니다.

## 6. GitHub 릴리스 만들기

1. 해당 커밋에 태그 `v<버전>`을 만듭니다(예: `v0.1.0`). 태그 이름은 공식 홈페이지의 다운로드 URL 규칙과 같아야 합니다.
2. GitHub에서 릴리스를 만들고 자산과 `SHA256SUMS`를 올립니다. 정식 검증 전이면 **Pre-release**로 표시합니다.
3. 릴리스 노트에 변경 요약, 알려진 한계, 서명 여부를 적습니다.

## 7. 공식 홈페이지

공식 홈페이지는 이 저장소 밖에서 따로 관리합니다. 이 저장소의 릴리스를 올린 뒤 홈페이지의 다운로드 정보 갱신은 그쪽 저장소에서 합니다. 가짜 URL, 해시, 크기를 적지 말고 `SHA256SUMS`와 같은 값만 쓰세요.

## CI

`.github/workflows/ci.yml`은 **수동 실행(`workflow_dispatch`)만** 합니다(2026-12-03 소유자 결정: 시험은 소유자 PC에서 한다). 빌드와 시험만 하며
비밀 값과 게시는 없습니다. 2026-12-03 실행에서는 통과하지 못했습니다: Windows 러너는 관리자 권한이라 일반 권한이 필요한
관리 채널 시험이 실패했고, Flutter 버전이 고정되지 않아 `flutter analyze`가 새 폐기 안내로 실패했습니다.

