# 빌드 가이드

**English summary.** Step-by-step builds: Windows (Bridge `agettalk-bridge`, admin CLI `agettalk-admin`, desktop GUI
`agettalk-desktop`, and the per-user Inno Setup `.exe` installer built by `installers/windows/build.ps1`), Android (APK/AAB; release signing keys are
never in the repo and release packaging is blocked until you configure your own), and iOS (needs a Mac; see the iOS notes,
the iOS code has never been built). All builds produced from this repo are unsigned development builds unless the
maintainer signs them. Do not use development builds with real data.

개발 빌드는 **미서명**이며 실제 데이터에 쓰지 않습니다. 시험 환경 변수와 데이터 폴더 규칙은
[INSTALL.md](INSTALL.md)를 먼저 읽으세요.

## 공통 준비

- 저장소 받기: `git clone https://github.com/Gm-Heo/agettalk.git`
- Rust stable(1.89 이상, `rustup`), Flutter stable
- 모든 Rust 의존성은 `Cargo.lock`으로 고정되어 있습니다. 재현 가능한 빌드는 `--locked`를 붙입니다.

## 빌드 스크립트 (설치 파일, OS별)

모든 스크립트는 버전을 루트 `Cargo.toml`의 `[workspace.package] version`에서 읽고, 결과와 `SHA256SUMS`를 `dist/`
(`.gitignore` 대상)에 씁니다. `SHA256SUMS`는 매번 `dist/`의 모든 `agettalk-*` 파일로 다시 만듭니다. `CARGO_TARGET_DIR`
(기본 `<저장소>/target`), `TMP`/`TEMP`/`TMPDIR`, `PUB_CACHE`, `GRADLE_USER_HOME`은 환경 변수를 따릅니다. **첫 빌드는
cargo, pub, Gradle, CocoaPods가 의존성을 내려받을 수 있습니다**(스크립트 자체는 아무것도 내려받지 않음). 서명 비밀 값은
어떤 스크립트에도 없습니다. 종료 코드: 0 성공, 2 이 OS에서 미지원(요약에서 SKIP), 그 밖은 실패.

| 스크립트 | OS | 결과 (`dist/`) | 상태 |
|---|---|---|---|
| `installers/windows/build.ps1`, `build.bat` | Windows | `agettalk-bridge-<버전>-windows-x64-setup.exe` (Inno Setup, 미서명) | **검증됨**(2026-12-03, 빌드·ISCC·`--help` 확인. 설치 실행은 안 함) |
| `installers/android/build.ps1`, `build.sh` | Windows / macOS / Linux | `android/key.properties`가 있으면 `agettalk-mobile-<버전>-android.apk`(+`-Aab`/`--aab`: `.aab`), 없으면 `agettalk-mobile-<버전>-android-debug.apk`(디버그 키, 배포 금지) | 미검증 |
| `installers/ios/build.sh` | macOS 전용 | 기본: `agettalk-mobile-<버전>-ios-unsigned.xcarchive.tar.gz`(서명 없음) / `--signed`: `agettalk-mobile-<버전>-ios.ipa`(Xcode 팀 설정) | 미검증(iOS 코드는 빌드된 적 없음) |
| `installers/macos/build.sh` | macOS 전용 | `AGETTALK.app`(관리 GUI·Bridge·관리 CLI, 아이콘, LaunchAgent 스크립트, ad-hoc 서명)과 `agettalk-bridge-<버전>-macos-<arch>.dmg`(미서명). `--allow-unsupported`는 무시 | **미검증**(Mac에서 실행된 적 없음, [MACOS-ko.md](MACOS-ko.md)) |
| `scripts/package-linux.sh` (`installers/linux/build.sh`는 이것을 부름) | Linux 전용(Windows에서는 `scripts/linux-check.sh package`로 Docker 안에서) | `agettalk-bridge-<버전>-linux-<x64|arm64>.tar.gz`, `agettalk-bridge_<버전>_<amd64|arm64>.deb`, `SHA256SUMS` (미서명) | x86_64만 검증됨(2026-12-04, Docker의 Debian 12: 빌드, 설치·제거 시험 `pkg-test`, `systemd-analyze verify`). aarch64는 그 기기에서 직접 빌드(미검증) |
| `scripts/build-all.ps1`, `build-all.bat` | Windows | windows → android, iOS는 SKIP | windows 단계만 검증됨 |
| `scripts/build-all.sh` | macOS / Linux | 그 OS 스크립트 → android → (macOS면) iOS | 미검증(`bash -n`만) |

- 옵션: `build-all.ps1 -Only windows,android -SkipTests -Offline`, `build-all.sh --only desktop,android,ios --skip-tests --offline
  [--allow-unsupported]`. 기본으로 빠른 확인(`agettalk-admin --help`, `flutter analyze`)을 하며, 시간이 오래 걸리는 `cargo test`는
  하지 않습니다(시험은 아래 "시험" 절). 끝에 단계별 OK/SKIP/FAIL 요약과 출력 폴더, `SHA256SUMS`를 보여 줍니다.
- `--offline`/`-Offline`: cargo(`CARGO_NET_OFFLINE=true`)와 `flutter pub get --offline`. `flutter build`는 Gradle의 `--offline`을
  넘길 방법이 없어 Gradle 캐시가 비어 있으면 네트워크를 쓸 수 있습니다.
- **macOS:** `installers/macos/build.sh`가 `.app`과 `.dmg`를 만들지만 Mac에서 실행된 적이 없습니다(첫 빌드가 첫 컴파일, 순서와 확인 목록은 [MACOS-ko.md](MACOS-ko.md)).
  **Linux**는 `installers/linux/build.sh`가 `scripts/package-linux.sh`로 tar.gz와 .deb를 만듭니다.
- **Android 서명:** 릴리스 빌드 타입에는 서명 설정이 없고 `requireReleaseSigning`이 막습니다(아래 "Android"). 파일 이름의 버전은
  Cargo 버전이며, 앱 자체의 버전은 `pubspec.yaml`의 `version`입니다(스크립트가 둘 다 표시).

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

### Windows 설치 파일 (`installers/windows`)

필요: 위 Rust 도구와 [Inno Setup 6](https://jrsoftware.org/isinfo.php)(`ISCC.exe`, 기본 위치
`C:\Program Files (x86)\Inno Setup 6`). WiX나 MSI는 쓰지 않으므로 결과는 `.exe` 설치 프로그램입니다.

- `installers/windows/agettalk.iss`: Inno Setup 스크립트. AppId는 고정 GUID이며 바꾸지 않습니다(업그레이드와 제거가
  이 값으로 설치를 찾음).
- `installers/windows/build.ps1`: ① `cargo build --release --locked`로 세 실행 파일을 `CARGO_TARGET_DIR`(없으면
  `target`)에 빌드하고 `cargo tree`에 `test-hooks`가 없는지 확인 ② 빠른 확인 `agettalk-admin --help`(`-SkipTests`로
  생략, Bridge와 GUI는 실행하지 않음) ③ `ISCC` 실행 ④ 출력 폴더의 모든 `agettalk-*`에 대해 `SHA256SUMS` 기록.
  버전은 루트 `Cargo.toml`의 `[workspace.package] version`에서 읽습니다.
- `installers/windows/build.bat`: 더블클릭용 래퍼. 인자를 그대로 `build.ps1`에 넘기고, 실패하면 멈춰서 종료 코드를 돌려줍니다.

```powershell
# 출력: dist\agettalk-bridge-<버전>-windows-x64-setup.exe, dist\SHA256SUMS (dist/는 .gitignore 대상)
$env:CARGO_TARGET_DIR = '<빌드 폴더>'    # 선택. 없으면 <저장소>\target
$env:CARGO_NET_OFFLINE = 'true'          # 선택. cargo가 내려받지 않게 함(필요한 crate가 이미 있어야 함)
installers\windows\build.bat
# 또는: powershell -NoProfile -ExecutionPolicy Bypass -File installers\windows\build.ps1 [-OutDir <폴더>]
#       [-Iscc <ISCC.exe 경로>] [-SkipCargoBuild] [-SkipTests]
```

cargo와 ISCC는 호출한 환경의 `TMP`/`TEMP`를 임시 폴더로 씁니다. 같은 입력이면 같은 설치 파일(같은 SHA-256)이 나왔습니다.

설치 프로그램의 동작:

- **현재 사용자 전용 설치**(`PrivilegesRequired=lowest`): 관리자 권한, Windows 서비스, 드라이버 없음. 기본 위치
  `%LOCALAPPDATA%\Programs\agettalk`. 데이터 폴더(`%LOCALAPPDATA%\AGETTALK`)나 그 안팎에는 설치를 거부합니다.
- 설치하는 것: `agettalk-bridge.exe`, `agettalk-admin.exe`, `agettalk-desktop.exe`, `README.md`, 라이선스
  (`LICENSE-MIT`, `LICENSE-APACHE`, `THIRD_PARTY.md`, `third_party\*`의 LICENSE와 oracledb `NOTICE.txt`),
  `docs\INSTALL.md`·`RECOVERY.md`·`NETWORK.md`, 한국어 안내 `AFTER-INSTALL-ko.txt`. 아이콘(`.ico`)은 아직 없어
  기본 아이콘을 씁니다(GUI 설계의 G8 단계).
- 시작 메뉴 `agettalk` 폴더: 관리 GUI, Bridge(콘솔), 설치 안내, 제거. 바탕 화면 바로 가기는 선택이며 기본은 꺼짐.
- **설치 프로그램은 방화벽, 포트, 공유기, Windows 보안 설정을 바꾸지 않습니다.** 방화벽 규칙은 설치할 때가 아니라, PC
  관리 앱에서 같은 네트워크 또는 인터넷 접속을 켜고 확인 단어를 입력한 뒤 UAC를 한 번 받았을 때만 만들어지며(관리자 권한으로
  올라가는 것은 Windows의 `netsh.exe`뿐), 제거할 때 그 규칙이 있으면 지웁니다. 공유기 포트 포워딩은 직접 합니다.
  자세한 내용은 [NETWORK.md](NETWORK.md)를 보세요.
- **로그인 시 자동 실행은 설치 프로그램이 켜지 않습니다.** PC 관리 앱의 체크박스(선택)로 사용자별 `HKCU\...\Run` 값을
  만들며, 제거할 때 그 값(과 WER 제외 값)을 지웁니다. 트레이 아이콘은 관리 앱에 들어 있습니다
  ([INSTALL.md](INSTALL.md)의 "플랫폼별 실행 형태").
- 설치와 제거 전에 `agettalk-bridge`, `agettalk-desktop`, `agettalk-admin`이 실행 중이면 진행하지 않고 종료를
  요청합니다(WMI로 확인). Bridge에는 이름 있는 mutex가 없어(단일 실행 잠금은 데이터 폴더의 `bridge.lock`) `AppMutex`를
  쓰지 않으며, 콘솔 창을 닫는 것은 안전한 종료가 아니므로 설치 프로그램이 대신 종료하지도 않습니다(`CloseApplications=no`).
- **제거는 설치한 파일과 바로 가기만 지웁니다.** 데이터 폴더와 `HKCU\Software\AGETTALK`(기기, 키, 감사 기록, 롤백
  기록)는 지우지 않습니다. 데이터를 일부러 지우려면 **제거하기 전에** [RECOVERY.md](RECOVERY.md)의 "처음부터 다시
  시작"(`agettalk-bridge recover`의 FORGET)을 따릅니다.
- **서명하지 않습니다**(설치 안내에 "미서명 개발 빌드 (서명 없음)"으로 표시). 서명은 소유자의 인증서로 따로 합니다
  ([RELEASING.md](RELEASING.md) 5절).
- DLL 로딩: 설치 폴더는 현재 사용자만 쓸 수 있는 사용자 프로필 아래이고, 설치 프로그램은 실행 파일 옆에 DLL을 두지
  않습니다. 내려받은 설치 파일은 다른 DLL이 없는 폴더에서 실행하는 것이 안전합니다.

macOS는 `.app`을 `/Applications`에 복사하고 로그인 자동 시작은 앱 안의 `launch-agent.sh install`(LaunchAgent)로 하며, 설치·제거는 데이터, 롤백 기록, 키체인 항목을 지우지 않습니다([MACOS-ko.md](MACOS-ko.md), 미검증). Linux는 tar.gz(계정별 `install.sh`, root 없이 `~/.local`)와 .deb(`/usr/lib/agettalk`, 사용자 유닛 `/usr/lib/systemd/user`, 아무 계정에서도 켜지 않음)를 만들며, 설치·업데이트·제거는 데이터와 키 파일을 지우지 않습니다. 순서는 [LINUX-ko.md](LINUX-ko.md).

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
