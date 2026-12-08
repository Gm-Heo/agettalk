# AGETTALK

**English summary.** AGETTALK connects AI agent CLIs (and plain SSH / database sessions) running on your own PC to a
messenger-style mobile app. There is no central server, account or relay: the phone talks directly to the *Bridge*
daemon on your PC over TLS 1.3 with per-device mutual TLS. The project is **pre-release (v0.1.0, nothing published),
has had no independent security review, and has only been verified on Windows 11 with automated tests**. iOS has never
been built, no real-device or real SSH/DB server tests exist yet. Do not use it with real data. Dual-licensed
MIT OR Apache-2.0. Documentation is Korean first, with a short English summary at the top of each user-facing file.

> **상태: 출시 전(pre-release).** 공개된 릴리스가 없고, 독립적인 보안 검토를 받지 않았습니다. 실제 데이터와 운영
> 서버에 쓰지 마세요. 아래 [플랫폼 상태](#플랫폼-상태)를 먼저 읽어 주세요.

## AGETTALK이란

사용자 PC에서 실행되는 AI 에이전트 CLI(범용 CLI 포함), SSH 터미널, DB 접속을 모바일 메신저 화면으로 다루는 독립형
도구입니다. **중앙 서버, 회원가입, 메시지 릴레이가 없습니다.** 모바일 앱은 PC의 Bridge에 직접 접속하고, 인증은 기기별
인증서(mTLS)와 하드웨어 키로 처리합니다. PTY 출력 해석과 승인 요청 판단은 모두 Bridge에서 하며 모바일은 표준 이벤트만
표시합니다.

## 구성 요소

| 구성 | 위치 | 기술 | 설명 |
|---|---|---|---|
| Bridge 데몬 (`agettalk-bridge`) | `crates/bridge-*` | Rust, Tokio, Axum, rustls | 실제 서버. 페어링, mTLS, PTY 방, SSH/DB 방, 암호화 저장소 |
| 관리 CLI (`agettalk-admin`) | `crates/bridge-admin-cli` | Rust | 로컬 관리 IPC로 Bridge를 제어(기기 등록·폐기, 긴급 차단 등) |
| 관리 GUI (`agettalk-desktop`) | `apps/desktop` | Rust, egui | 관리 화면. GUI를 닫아도 Bridge는 계속 실행(Windows는 창을 닫으면 알림 영역 아이콘으로 숨음) |
| 모바일 앱 | `apps/mobile` | Flutter, Kotlin, Swift | Android, iOS. Keystore / Secure Enclave 키 |
| 벤더링한 라이브러리 | `third_party/` | Rust | 보안 패치를 적용한 외부 crate. [THIRD_PARTY.md](THIRD_PARTY.md) |

## 보안 모델 요약

보안이 기능 수와 편의성보다 우선입니다. 자세한 내용은 [위협 모델](docs/security/THREAT_MODEL.md)과
[보안 요구사항](docs/security/SECURITY_REQUIREMENTS.md)을 보세요.

- 기본은 `127.0.0.1` 바인드. 외부 접속은 PC에서 명시적으로 켜야 합니다.
- TLS 1.3만 사용하고, 모바일 기기마다 mTLS 인증서를 발급합니다. 기기 폐기는 연결 중에도 즉시 적용됩니다.
- 페어링은 QR(주소, 서버 키 pin, 1회 토큰)과 양쪽 확인 코드(SAS)로 진행합니다.
- 저장소는 SQLCipher로 암호화하고 키는 OS 보호 기능에 보관합니다(현재 Windows만).
- SSH/DB 비밀번호는 저장하지 않습니다. 중요한 실행에는 생체 인증 등 기기 인증을 요구합니다.
- 잘못된 입력은 거부합니다(엄격한 디코딩, fail-closed). 비밀 값은 로그에 남기지 않습니다.
- 한계: 격리(샌드박스) 라벨은 검증 전에는 쓰지 않습니다([ADR-0003](docs/adr/0003-isolation-labels.md)). 독립 보안 검토를 받지
  않았습니다.

취약점은 공개 이슈가 아니라 비공개로 제보해 주세요: [SECURITY.md](SECURITY.md).

## 기능

- 모바일 메신저 화면에서 AI 에이전트 CLI를 채팅방 단위의 독립 세션으로 실행(방마다 PTY, 입력 큐)
- AI Talk 단체방: 한 방에서 여러 AI CLI 에이전트와 대화(`@handle`·`@all`·`#project` 접두 토큰만 라우팅, 에이전트별 lane). `all`·`owner`·`schedule`·`system`·`bridge`는 예약 handle이라 에이전트 이름으로 쓸 수 없고, 에이전트가 쓰는 폴더(root)는 PC에서만 정하며 CLI 설정 폴더(`ai_cli_config`)는 root로 거부
- MCP 서버·에이전트 간 위임·스케줄러·상시 승인은 코드와 자동 시험(가짜 환경)까지 구현되어 있지만 **빌드 게이트(`bridge-rooms/src/features.rs`)가 모두 꺼져 있어 이 빌드에서는 동작하지 않음**. 실제 CLI·휴대폰으로는 검증하지 않음(`docs/security/SECURITY_REQUIREMENTS.md`)
- 승인 요청 처리: Bridge가 만든 선택지(optionId)만 모바일이 전송, 서버가 1회 소비
- 이벤트 동기화(순서 커서, 재연결 후 replay)
- 파일 전송(청크, SHA-256, 덮어쓰기 승인, 자동 실행 없음)
- SSH 터미널방, DB 접속방(MySQL, PostgreSQL, Oracle). AI/LLM을 거치지 않는 규칙 기반 조회와 `@c` 직접 명령
- DB 접속은 직접 연결 또는 SSH 터널 경유
- 긴급 차단, 기기 관리, 백업 복원 롤백 감지와 복구 명령
- 관리 CLI와 egui 관리 GUI

미구현 또는 미검증 기능은 [SPEC](docs/SPEC.md), [개발 계획](docs/DEV_PLAN.md), 각 설계 문서의 상태 표기를 기준으로 합니다.

## 플랫폼 상태

"검증"은 자동 테스트를 실제로 실행해 통과한 경우만 뜻합니다. 근거는
[SECURITY_TEST_RESULTS](docs/security/SECURITY_TEST_RESULTS.md)입니다.

| 대상 | 상태 | 비고 |
|---|---|---|
| Bridge, 관리 CLI (Windows 11 x64) | 검증(자동 테스트) | Windows에서만 시작됩니다. 실제 출시 빌드 설치 파일은 아직 없음 |
| 관리 GUI (Windows) | 검증(자동 테스트 32개) | `-p agettalk-desktop`으로 빌드 (화면 수동 점검 기록은 문서에 없음) |
| Bridge (Linux) | 검증(컨테이너 자동 테스트) | 실제 기기 확인은 소유자, [LINUX-ko.md](docs/LINUX-ko.md) |
| Bridge·관리 GUI (macOS) | **미검증** | Mac에서 빌드·실행된 적 없음, [MACOS-ko.md](docs/MACOS-ko.md) |
| 모바일 Dart 코드 | 검증(`flutter analyze`, `flutter test`) | Windows PC에서 실행 |
| Android (JVM 단위 시험, Bridge 연동 시험) | 검증 | 소프트웨어 키 사용 |
| Android 실기기(하드웨어 키 mTLS, 생체 인증) | **미검증** | 실기기 시험 없음 |
| iOS | **미검증** | 한 번도 빌드하지 않음. Swift 코드는 컴파일러 없이 작성됨([iOS 노트](apps/mobile/ios/AGETTALK_IOS_NOTES.md)) |
| SSH/DB 방 (실제 서버) | **미검증** | 실제 SSH, MySQL, PostgreSQL, Oracle 서버로 시험하지 않음 |
| 코드 서명, 스토어 배포 | 없음 | 모든 빌드는 미서명 개발 빌드 |

## 다운로드

아직 공개 릴리스가 없습니다. 릴리스가 생기면 [GitHub Releases](https://github.com/Gm-Heo/agettalk/releases)에서
받습니다. 각 릴리스에는 `SHA256SUMS`가 함께 올라가며, 받은 파일의 해시를 확인하세요. 미서명 빌드는 OS 경고가 표시됩니다.
소스에서 직접 빌드하려면 [docs/BUILDING.md](docs/BUILDING.md)를 보세요. 설치 파일을 만드는 OS별 스크립트
(`installers/*/build.*`, `scripts/build-all.*`)는 [빌드 스크립트](docs/BUILDING.md#빌드-스크립트-설치-파일-os별) 절에 있습니다.

공식 홈페이지는 이 저장소와 별도로 관리하며, 다운로드는 이 저장소의 GitHub Releases를 가리킵니다.

## 빠른 시작 (개발 빌드)

개발 빌드는 실제 데이터에 쓰지 않습니다. 자세한 설정(테스트용 환경 변수 포함)은 [docs/INSTALL.md](docs/INSTALL.md)와
[docs/BUILDING.md](docs/BUILDING.md)에 있습니다.

```sh
git clone https://github.com/Gm-Heo/agettalk.git
cd agettalk

# Bridge와 관리 CLI (Rust stable 1.89+, Windows는 MSVC Build Tools)
cargo build --workspace

# 모바일
cd apps/mobile && flutter pub get && flutter test
```

`cargo test --workspace`는 테스트용 폴더 환경 변수가 필요합니다([docs/INSTALL.md](docs/INSTALL.md)). 복구 절차와 데이터
폴더 규칙을 읽기 전에는 `agettalk-bridge`를 실제 데이터 위치에서 실행하지 마세요.

## 문서

[docs/README.md](docs/README.md)에 전체 색인이 있습니다. 자주 찾는 문서:

- [기능명세](docs/SPEC.md), [프로토콜](docs/PROTOCOL.md), [네트워크 구성](docs/NETWORK.md), [복구](docs/RECOVERY.md)
- [위협 모델](docs/security/THREAT_MODEL.md), [보안 요구사항](docs/security/SECURITY_REQUIREMENTS.md)
- [ADR(설계 결정 기록)](docs/adr/), [설계 문서](docs/design/)
- [빌드](docs/BUILDING.md), [릴리스 절차](docs/RELEASING.md), [변경 이력](CHANGELOG.md)

## 라이선스

[MIT](LICENSE-MIT) 또는 [Apache-2.0](LICENSE-APACHE) 중 원하는 쪽을 선택해 사용할 수 있습니다(`MIT OR Apache-2.0`).
`third_party/` 아래의 벤더링 crate는 각자의 원래 라이선스를 따릅니다: [THIRD_PARTY.md](THIRD_PARTY.md).

기여물은 별도 표시가 없으면 같은 두 라이선스로 제공되는 것으로 봅니다.

**상표:** 라이선스는 코드에만 적용됩니다. "agettalk" 이름과 로고·아이콘은 라이선스에 포함되지 않습니다.
포크를 배포할 때는 다른 이름과 아이콘을 써야 합니다. 자세한 내용은 [TRADEMARKS.md](TRADEMARKS.md)를 보세요.

## 기여

[CONTRIBUTING.md](CONTRIBUTING.md)를 읽어 주세요. 보안 규칙(비밀 값 로깅 금지, 엄격한 디코딩, fail-closed, 새 의존성은
먼저 논의)은 모든 변경에 적용됩니다. 취약점 제보는 [SECURITY.md](SECURITY.md)를 따릅니다.
