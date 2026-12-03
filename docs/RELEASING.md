# 릴리스 절차

**English summary.** Releases are published as GitHub Releases at https://github.com/Gm-Heo/agettalk/releases. Steps:
bump versions, update `CHANGELOG.md`, build artifacts from a clean release build, write a SHA-256 `SHA256SUMS` file, sign
(optional until the owner provides keys), create a `v<version>` release and upload, then add the entries (URL, size,
SHA-256, signed flag) to `apps/website/src/config/releases.ts`. Signing keys are never in the repo; code signing and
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
- 홈페이지: `apps/website/package.json`의 `version`(선택).
- 버전은 `x.y.z` 또는 `x.y.z-pre.1` 형식(semver, 앞에 `v` 없이)입니다. 홈페이지 검증이 이 형식을 요구합니다.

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

### 기대하는 자산 이름 (홈페이지 설정과 맞춤)

패턴: `agettalk-bridge-<버전>-<os>-<arch>.<확장자>`. `<os>`는 `windows`/`macos`/`linux`, `<arch>`는 `x64`/`arm64`
(`apps/website/src/config/releases.ts`의 `ReleaseOS`, `ReleaseArch`와 같습니다). 홈페이지의 다운로드 카드는 아래 조합을 찾습니다.

| 카드 | os / arch | 예시 파일 이름 |
|---|---|---|
| Windows | `windows` / `x64` | `agettalk-bridge-0.1.0-windows-x64-setup.exe` (Inno Setup `.exe` 설치 프로그램, `installers/windows/build.ps1`) |
| macOS Apple Silicon | `macos` / `arm64` | `agettalk-bridge-0.1.0-macos-arm64.dmg` |
| macOS Intel | `macos` / `x64` | `agettalk-bridge-0.1.0-macos-x64.dmg` |
| Linux x86_64 | `linux` / `x64` | `agettalk-bridge-0.1.0-linux-x64.tar.gz` |
| Linux aarch64 | `linux` / `arm64` | `agettalk-bridge-0.1.0-linux-arm64.tar.gz` |

현재 Bridge는 Windows에서만 시작되므로 첫 릴리스에는 Windows 자산만 있을 수 있습니다. 없는 카드는 계속 "출시 예정"으로
남깁니다. 확장자는 실제 산출물에 맞추며, 정확한 이름은 `releases.ts`의 `url`이 정합니다. 모바일 앱 파일(`.apk`, `.aab`)을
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

## 6. GitHub 릴리스 만들기

1. 해당 커밋에 태그 `v<버전>`을 만듭니다(예: `v0.1.0`). 태그 이름은 홈페이지 URL 규칙과 같아야 합니다.
2. GitHub에서 릴리스를 만들고 자산과 `SHA256SUMS`를 올립니다. 정식 검증 전이면 **Pre-release**로 표시합니다.
3. 릴리스 노트에 변경 요약, 알려진 한계, 서명 여부를 적습니다.

## 7. 홈페이지 갱신

`apps/website/src/config/releases.ts`의 `releases` 배열에 자산마다 항목을 추가합니다.

```ts
{
  os: 'windows',
  arch: 'x64',
  version: '0.1.0',
  url: releaseAssetUrl('0.1.0', 'agettalk-bridge-0.1.0-windows-x64-setup.exe'),
  sizeBytes: 12345678,            // 실제 바이트 수
  sha256: '<소문자 hex 64자>',     // SHA256SUMS와 같은 값
  notes: ['변경 사항'],
  signed: false,                  // 실제 서명된 경우에만 true
  releasedAt: '2027-01-15',
},
```

`url`은 `https://github.com/Gm-Heo/agettalk/releases/download/v<버전>/<파일명>` 형식만 통과합니다(`src/lib/releases.ts`의
`validateReleases`). `npm run typecheck && npm run build`로 검증하며, 형식이 틀리면 빌드가 실패합니다. 가짜 URL, 해시, 크기를
넣지 마세요. 홈페이지는 빌드 시 네트워크에 접속하지 않으므로 값은 손으로 맞춰야 합니다.

## CI

`.github/workflows/ci.yml`은 push와 PR에서 빌드와 시험만 합니다(비밀 값 없음, 게시 없음). 처음 작성한 초안이며 아직 한 번도
실행하지 않았습니다. Windows 시험은 환경 변수로 지정하는 안전한 시험 폴더가 필요해 러너에서 실패할 수 있으므로, 첫 실행
결과를 보고 고치세요.
