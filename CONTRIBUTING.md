# 기여 가이드

**English summary.** Thanks for helping. This is a security-sensitive project: security rules (no secret logging, strict
decoding, fail-closed, no new dependencies without discussion, record patches to `third_party/` in
`AGETTALK_PATCHES.md`) apply to every change. Before opening a PR run `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` (see the test setup in `docs/INSTALL.md`), `cargo audit`, and for
mobile `flutter analyze` / `flutter test` plus Gradle unit tests. Protocol changes must update `docs/PROTOCOL.md` and both
the Rust and Dart sides in the same PR. Contributions are licensed under MIT OR Apache-2.0. Report vulnerabilities
privately (see `SECURITY.md`), never in public issues.

AGETTALK은 보안이 중요한 프로젝트입니다. 작은 수정이라도 아래 규칙을 지켜 주세요.

## 개발 환경

| 대상 | 필요한 것 |
|---|---|
| Bridge, CLI, GUI | Rust stable(1.89 이상, `rust-version` 참고). Windows는 MSVC Build Tools. 현재 Bridge는 Windows에서만 시작됩니다 |
| 모바일 | Flutter stable(Dart 3.13 이상), Android SDK(+JDK, Gradle wrapper 사용) |
| iOS | Mac, Xcode. Windows/Linux에서는 iOS를 빌드할 수 없습니다([iOS 노트](apps/mobile/ios/AGETTALK_IOS_NOTES.md)) |
| 홈페이지 | Node.js 20.18 이상, npm. 홈페이지 빌드에만 쓰며 Bridge와 무관합니다 |

## 저장소 구조

| 경로 | 내용 |
|---|---|
| `crates/bridge-protocol` | 프로토콜 메시지 정의와 엄격한 디코딩 |
| `crates/bridge-security` | TLS, 인증서, 페어링, 정책 |
| `crates/bridge-storage` | SQLCipher 저장소, 키 보호, 롤백 감지, 폴더 권한 |
| `crates/bridge-pty`, `bridge-rooms`, `bridge-remote` | PTY·터미널 변환, 방 관리, SSH/DB 원격 방 |
| `crates/bridge-admin`, `admin-view`, `bridge-admin-cli` | 관리 IPC, 화면 모델, CLI(`agettalk-admin`) |
| `crates/bridge-daemon` | Bridge 데몬(`agettalk-bridge`) |
| `apps/desktop` | egui 관리 GUI |
| `apps/mobile` | Flutter 앱, Android(Kotlin), iOS(Swift) 네이티브 보안 코드 |
| `apps/website` | Next.js 정적 홈페이지 |
| `third_party/` | 패치한 외부 crate([THIRD_PARTY.md](THIRD_PARTY.md)) |
| `tests/` | 통합, 프로토콜, 보안 시험과 픽스처 |
| `docs/` | 설계·프로토콜·보안 문서([색인](docs/README.md)) |
| `installers/` | 플랫폼별 설치 파일 작업 폴더(현재 비어 있음) |

## 빌드와 테스트

변경한 부분만 먼저 시험하고, PR 전에 해당 구성 요소의 전체 시험을 실행하세요. 단계별 빌드는
[docs/BUILDING.md](docs/BUILDING.md)에 있습니다.

### Rust

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace            # 테스트 폴더 환경 변수 필요: docs/INSTALL.md "테스트 설정"
cargo audit                       # cargo install cargo-audit 필요
```

- 기본 `cargo build`/`cargo test`는 GUI를 제외합니다. GUI는 `-p agettalk-desktop`을 지정합니다.
- 저장소 테스트는 시스템 드라이브/temp를 거부하고 무작위 이름의 폴더와 레지스트리 키만 씁니다. 지정한 환경 변수 폴더가
  안전하지 않으면 실패하는 것이 정상입니다.
- `cargo audit`는 `third_party/`의 path crate를 검사하지 못합니다. 해당 crate를 바꿨다면 수동으로 확인하세요.

### 모바일

```sh
cd apps/mobile
flutter pub get
flutter analyze
flutter test
cd android && ./gradlew :app:testDebugUnitTest      # Windows: gradlew.bat
```

실기기가 필요한 시험(하드웨어 키, 생체 인증)은 실행하지 않은 채 통과로 적지 마세요. iOS 변경은 Mac에서 빌드하고
시험한 경우에만 검증으로 적습니다.

### 홈페이지

```sh
cd apps/website
npm ci
npm run typecheck
npm run build
```

## 보안 규칙 (모든 변경에 적용)

1. **비밀 값을 로그에 남기지 않습니다.** 비밀번호, 토큰, 개인키, 세션 키, SQL/명령 본문과 결과, 터미널 출력은 로그, 오류
   메시지, `Debug` 출력, 패닉 메시지에 넣지 않습니다. 비밀 값은 사용 후 `zeroize`합니다.
2. **엄격하게 디코딩합니다.** 알 수 없는 필드, 중복 키, 길이 초과, 잘못된 UTF-8, 범위 밖 값은 거부합니다. 입력 크기와
   개수에 상한을 둡니다.
3. **실패하면 닫습니다(fail-closed).** 검증을 못 하거나 상태를 알 수 없으면 허용하지 않고 거부합니다. 평문이나 약한
   방식으로 조용히 되돌리지 않습니다.
4. **새 의존성은 먼저 논의합니다.** 이슈로 필요성, 대안, 유지보수 상태, 라이선스, 취약점 기록을 올리고 합의한 뒤 추가합니다.
   Rust 의존성은 `=`로 정확한 버전을 고정하고 `Cargo.lock`을 함께 갱신합니다.
5. **`third_party/`를 바꾸면 그 폴더의 `AGETTALK_PATCHES.md`(와 diff)에 이유와 변경을 기록합니다.** 원본 라이선스 파일은
   바꾸지 않습니다.
6. 보안 기능은 화면, 문서, 성공 응답만으로 완료로 보지 않습니다. 실패해야 하는 요청이 실제로 실패하는 시험이 필요합니다.
7. 검증하지 않은 것을 검증했다고 쓰지 않습니다. 실행하지 않은 시험은 "미검증"으로 적습니다.
8. 비밀 값, 키, 인증서, 서명 키, 개인 정보(이름, 이메일, 로컬 경로)를 커밋하지 않습니다. `.gitignore`가 막는 파일을 강제로
   추가하지 마세요.

## 일부러 깨 보는 시험 (deliberate-break)

보안 시험은 "통과한다"가 아니라 "보호 코드를 빼면 실패한다"를 보여야 의미가 있습니다. 보안과 관련된 변경 PR에는 다음을
수행했다고 적어 주세요.

1. 새 보호 코드(검증, 거부 경로, 상한)를 임시로 되돌리거나 무력화합니다.
2. 대응하는 시험이 **실패하는지** 확인합니다. 실패하지 않으면 시험이 보호를 증명하지 못하므로 시험을 고칩니다.
3. 변경을 원복하고 시험이 통과하는지 확인합니다.

PR 본문에 어떤 보호를 어떻게 깼고 어떤 시험이 실패했는지 적습니다. 임시 변경은 커밋하지 않습니다.

## 프로토콜을 바꿀 때

프로토콜([docs/PROTOCOL.md](docs/PROTOCOL.md))은 Bridge(Rust)와 모바일(Dart)의 단일 계약입니다.

- 같은 PR에서 `docs/PROTOCOL.md`, Rust(`crates/bridge-protocol`), Dart(`apps/mobile/lib/protocol/`)를 함께 고칩니다.
- 양쪽 시험(교차 벡터 포함)을 갱신하고, 서명 입력이나 SAS 같은 암호 관련 변경은 벡터가 양쪽에서 같은 값을 내는지
  확인합니다.
- 호환성이 깨지면 버전과 마이그레이션을 문서에 적고, 보안 결정이 바뀌면 [ADR](docs/adr/)을 추가하거나 갱신합니다.

## 커밋과 PR

- 커밋은 한 가지 목적만 담고, 제목은 무엇을 왜 바꿨는지 알 수 있게 씁니다(한국어 또는 영어).
- PR은 작게 유지하고 [PR 템플릿](.github/PULL_REQUEST_TEMPLATE.md)의 보안 체크리스트를 채웁니다.
- 위의 fmt, clippy, 테스트 결과(또는 실행하지 못한 이유)를 적습니다. 요청하지 않은 리팩터링, 이름 변경, 서식 변경은
  섞지 않습니다.
- 동작이나 보안 속성이 바뀌면 관련 문서(`docs/`, ADR, 위협 모델, `CHANGELOG.md`)를 함께 고칩니다.
- 기여하는 코드는 `MIT OR Apache-2.0`으로 제공하는 것에 동의한 것으로 봅니다.

## 문의와 제보

- 버그와 기능 제안: GitHub 이슈(비밀 값, 토큰, 키, 비밀이 담긴 로그는 올리지 마세요).
- 취약점: **공개 이슈에 올리지 말고** [SECURITY.md](SECURITY.md)의 비공개 경로를 사용하세요.
