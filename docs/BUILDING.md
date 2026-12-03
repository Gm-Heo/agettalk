# 빌드 가이드

**English summary.** Step-by-step builds: Windows (Bridge `agettalk-bridge`, admin CLI `agettalk-admin`, desktop GUI
`agettalk-desktop`, and the `installers/` folder, which is currently empty), Android (APK/AAB; release signing keys are
never in the repo and release packaging is blocked until you configure your own), and iOS (needs a Mac; see the iOS notes,
the iOS code has never been built). All builds produced from this repo are unsigned development builds unless the
maintainer signs them. Do not use development builds with real data.

개발 빌드는 **미서명**이며 실제 데이터에 쓰지 않습니다. 시험 환경 변수와 데이터 폴더 규칙은
[INSTALL.md](INSTALL.md)를 먼저 읽으세요.

## 공통 준비

- 저장소 받기: `git clone https://github.com/Gm-Heo/agettalk.git`
- Rust stable(1.89 이상, `rustup`), Flutter stable, Node.js 20.18+ (홈페이지만)
- 모든 Rust 의존성은 `Cargo.lock`으로 고정되어 있습니다. 재현 가능한 빌드는 `--locked`를 붙입니다.

## Windows

필요: Windows 10/11 x64, Rust stable + MSVC Build Tools(C++ 데스크톱 개발 워크로드). OpenSSL, perl, nasm은 필요 없습니다
(SQLCipher를 libtomcrypt로 컴파일하며 C 컴파일러만 필요, 첫 빌드 약 1분).

### Bridge와 관리 CLI

```powershell
cargo build --release --locked -p bridge-daemon -p bridge-admin-cli
# 결과: target\release\agettalk-bridge.exe, target\release\agettalk-admin.exe
```

- 배포용 파일은 반드시 이 전용 출시 빌드로 새로 만듭니다. `cargo test`가 남긴 `target` 파일에는 `test-hooks`가 들어
  있을 수 있어 배포하지 않습니다. 확인: `cargo tree -p bridge-daemon -e normal,build,features` 출력에 `test-hooks`가 없어야
  합니다.
- 기본 `cargo build --workspace`는 GUI를 제외합니다.
- 실제 데이터 위치에서 실행하기 전에 [RECOVERY.md](RECOVERY.md)를 읽으세요.

### 관리 GUI

```powershell
cargo build --release --locked -p agettalk-desktop
# 결과: target\release\agettalk-desktop.exe
```

egui가 무거워 첫 빌드가 오래 걸립니다.

### 설치 파일 (`installers/`)

`installers/windows`, `installers/macos`, `installers/linux`는 **현재 비어 있습니다.** MSI/EXE 설치 프로그램 스크립트는
아직 없으므로 지금 릴리스에는 빌드한 실행 파일을 압축해 올리는 방식을 쓰게 됩니다([RELEASING.md](RELEASING.md)). 설치
프로그램을 추가하는 기여는 환영하며, 추가할 때 이 절과 `docs/RELEASING.md`의 자산 이름 표를 함께 고치세요.

### 시험

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace       # INSTALL.md의 "테스트 설정" 환경 변수 필요
```

## Android

필요: Flutter stable, Android SDK(Flutter가 안내하는 버전), JDK. Gradle은 저장소의 wrapper를 씁니다.

```sh
cd apps/mobile
flutter pub get
flutter analyze
flutter test
flutter build apk --debug                 # 개발용 디버그 APK (디버그 키로 서명됨, 배포 금지)
cd android && ./gradlew :app:testDebugUnitTest      # Windows: gradlew.bat
```

### 릴리스 APK/AAB

```sh
cd apps/mobile
flutter build apk --release
flutter build appbundle --release
```

**서명 키는 저장소에 없습니다.** 릴리스 빌드 타입에는 서명 설정이 의도적으로 없고, 설정하지 않으면
`requireReleaseSigning` 작업이 패키징을 중단합니다. 디버그 키로 릴리스를 만들지 마세요. 서명하려면 소유자가 자신의
키스토어를 저장소 밖에 보관하고, **로컬에서만** `android/key.properties`(`.gitignore` 대상)와 `app/build.gradle.kts`의
`signingConfig`를 구성합니다. 키스토어, 비밀번호, `key.properties`는 커밋하지 않습니다. Play 앱 서명과 스토어 배포는
소유자의 계정과 승인이 필요합니다([RELEASING.md](RELEASING.md)).

패키지 이름은 `io.initl.agettalk`입니다. 식별자 소유권과 스토어 계정은 배포 전에 확인해야 합니다.

실기기(하드웨어 키 mTLS, 생체 인증) 검증은 아직 하지 않았습니다.

## iOS

**Mac과 Xcode가 필요합니다.** iOS 코드는 컴파일러 없이 작성되었고 **한 번도 빌드하지 않았습니다.** Mac에서 확인할
항목과 기대 결과는 [apps/mobile/ios/AGETTALK_IOS_NOTES.md](../apps/mobile/ios/AGETTALK_IOS_NOTES.md)에 있습니다.

```sh
cd apps/mobile
flutter pub get
flutter build ios --debug --no-codesign      # 컴파일 오류 확인
cd ios
xcodebuild test -workspace Runner.xcworkspace -scheme Runner \
  -destination 'platform=iOS Simulator,name=iPhone 15' -only-testing:RunnerTests
```

- 시뮬레이터에는 Secure Enclave가 없어 키 생성이 `key.not_hardware_backed`로 끝나는 것이 정상입니다.
- 서명(개발 팀, 프로비저닝 프로파일, 인증서)은 Xcode에서 소유자가 로컬로 설정합니다. 인증서, `.p12`, `.mobileprovision`,
  `.p8` 키는 저장소에 넣지 않습니다(`.gitignore`가 막습니다).
- 이 노트의 항목을 Mac에서 확인하기 전에는 iOS 배포를 하지 않습니다.

## 홈페이지

```sh
cd apps/website
npm ci
npm run typecheck
npm run build        # 결과: apps/website/out (정적 파일)
```

다운로드 링크는 `src/config/releases.ts`의 릴리스 목록에서 오며, 빌드 시 네트워크를 쓰지 않습니다.
