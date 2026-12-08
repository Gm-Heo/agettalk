# 보안 테스트 결과

환경: Windows 11 Pro 10.0.26200 x64, Rust 1.100.1 (MSVC), Flutter 3.47.8, Node 20.18.0. 실행일 2026-12-01.
**Windows 외 플랫폼(macOS, Linux, iOS, Android 실기기)에서는 어떤 보안 테스트도 실행하지 않았다 → 미검증.**

## 요약

| 항목 | 명령 | 결과 |
|---|---|---|
| Bridge 전체 테스트 | `cargo test --workspace --locked --offline` | **547 passed / 0 failed / 6 ignored.** 메인 에이전트가 4단계(복구 결정표, `recover` 명령, FORGET)와 A29 daemon 수정을 마친 뒤 새로 만든 D의 빌드 폴더에서 재실행했다. 실행 전후 소스의 SHA-256이 같았다. clippy, fmt, `cargo audit --no-fetch`도 통과했다. 출시 기능 트리에 `test-hooks`가 없다. 실행 뒤 시험 폴더, 실제 데이터 폴더, AGETTALK 크래시 덤프는 남지 않았다. `ignored`는 보조 프로세스 1개, 측정 1개, symlink 권한이 필요한 시험 3개, 8.3 짧은 이름 시험 1개다. 구현 에이전트의 기록에 따르면 1.5초 강제 종료 시험은 다른 빌드와 함께 10회 실행해 모두 통과했다. 리뷰에서 FORGET 삭제 순서 문제(손상된 슬롯이 있을 때)가 나왔다. **이 결과는 그 수정 전 소스에만 해당한다** |
| 저장소 | 위 전체 테스트에 포함 | **165 passed / 0 failed / 4 ignored.** 롤백 기록과 폴더 권한 검사를 시작·저장 과정에 연결했다. 프로세스 강제 종료 시험을 정전 시험으로 보지 않는다. **복구 명령(4단계)이 없으므로 실제 데이터에는 사용할 수 없다** |
| 관리 IPC 메시지·Windows pipe | `bridge-admin` 패키지의 `cargo test --offline --locked -- --nocapture` | **469 passed / 2 skipped / 6 ignored / 0 failed.** 메인 에이전트가 A29 수정(닫힘 상태 정합성, 거부·취소 재시도, 공통 종료 기준표) 이후 새로 만든 D의 빌드 폴더에서 재실행했다. 실행 전후 소스의 SHA-256이 같았다. clippy, fmt, `cargo audit --no-fetch`도 통과했다. STUCK은 0건이다. libtest는 건너뛴 시험도 통과로 세어 471로 표시한다. 건너뛴 시험은 원격 PC가 필요한 `NU` 시험과, C에 임시 프로필을 만들기 때문에 기본으로 실행하지 않는 실제 AppContainer 시험이다. 부록 6·A26·A27·A24는 묶음 리뷰를 마쳤고, 그 결과를 A29에서 고쳤다. IPC 서버는 아직 없다 |
| 의존성 취약점 | `cargo audit --no-fetch` (전체 워크스페이스), `cargo audit` (`bridge-admin`, A9 이후) | 0건(메인 에이전트 재실행). 전체 워크스페이스는 2026-12-01 11:48(+0100) 커밋까지 받아 둔 취약점 정보로 확인했다. 그 뒤에 공개된 취약점은 포함되지 않는다. 직접 수정한 `libsqlite3-sys` 경로 패키지는 **검사하지 않는다**(SEC-SUPPLY-01) |
| Lint·형식 | `clippy --all-targets -- -D warnings`, `cargo fmt --check`, `cargo check --release -p bridge-daemon` | 위 전체 시험과 같은 소스에서 모두 통과했다(메인 에이전트 재실행). 출시용 기능 트리에 `test-hooks`가 없다. `bridge-admin`은 A23 이후 통과했다 |
| 출시용 의존성에 `test-hooks`가 있는지 확인 | `cargo tree -p bridge-daemon -e normal,build,features` | 0건(메인 에이전트 재실행). 실제 출시 파일은 만들지 않았다 |
| 되돌려 보는 시험 | 보호 코드를 일부러 되돌림 | 작업별로 서브에이전트가 실행하고 보고했다. 아래에 따로 적은 것을 제외하면 메인 에이전트가 다시 실행하지 않았다. C 드라이브를 정리하면서 **원본 로그는 삭제했다** |
| 모바일 (Dart) | `flutter analyze` / `flutter test` | **0 issues / 214 passed.** 메인 에이전트 재실행. 현재 SAS v2 교차 벡터는 `510148`이며, 이전 v1 벡터 `129782`는 폐기했다 |
| Android JVM | `:app:testDebugUnitTest` | 연동 시험 12개를 제외하고 61 passed(서브에이전트 보고). 소프트웨어 키와 JDK TLS를 쓴다 |
| Kotlin ↔ 실제 Bridge 연동 | `BridgeInteropTest` | **12개 시험을 3회 실행해 모두 통과, 건너뛴 시험 없음.** 메인 에이전트가 결과 XML을 확인했다. SHA-256 `830fb1bc…ff2`인 Bridge에만 해당하는 결과다. 이후 소스가 바뀌었고 이 파일도 삭제했으므로 **현재 Bridge로 다시 실행해야 한다.** Dart, Conscrypt, Keystore, 실제 폰은 포함하지 않는다 |
| 홈페이지 | `npm run build`, `npm audit` | 초기 구현 시점에 성공 / 0 vulnerabilities |

**읽는 방법:** 각 결과는 실행 당시의 소스에만 해당한다. "메인 에이전트 재실행"이라고 적지 않은 결과는 서브에이전트가 보고한 것이다. `ignored`와 `SKIPPED`는 통과가 아니다. 리뷰에서 나온 문제를 고치거나 저장소 보호를 연결하면 다시 실행하고 기록한다.

## 실제 검증 완료 (Windows, 자동화)

| ID | 시나리오 | 증거 (실패해야 할 요청이 실패) |
|---|---|---|
| SEC-AUTH-01 | 클라이언트 인증서 없음 | TLS alert `CertificateRequired` |
| SEC-AUTH-02 | 타 CA/자체서명 인증서 (같은 id·serial 등록) | `UnknownCA` |
| SEC-AUTH-03 | 서버 pin 불일치 | 클라이언트가 token 전송 전 중단, token 미소비 |
| SEC-AUTH-04 | 자체 CA 발급이나 미등록 | `AccessDenied` |
| SEC-AUTH-05 | 만료 인증서 (handshake / 연결 중) | `CertificateExpired` / WS 4401 |
| SEC-REVOKE-01/02 | 폐기 기기 handshake / 활성 WS·keep-alive | `CertificateRevoked` / 3초 내 4401, 401 |
| SEC-REVOKE-03 | TLS resumption | 항상 Full handshake, 폐기 기기 복귀 불가 |
| SEC-PAIR-* | 토큰 재사용, 5회 실패 잠금, 16스레드 동시 소비 1명만 성공, 120초 만료, PC 승인 없이 미등록, 변조/키 교체 CSR, 클라이언트 지정 CN/EKU 무시 | 전부 거부 |
| SEC-PAIR-09 | 페어링 listener → 서비스 경로 / 반대 | 404, WS upgrade 거부 |
| SEC-AUTHZ (principal) | payload deviceId ≠ TLS principal | `auth.principal_mismatch` |
| SEC-PROTO-* | unknown type/field, 깊이 초과, 크기 초과, clientRequestId 중복·누락 | 거부 |
| SEC-APPR-* | 재사용, digest 변경, 잘못된 option, 권한 없음, 만료, generation 변경, pty_detected+verified 생성 | 거부; 전달 실패 → `delivery_unknown` 재전송 없음 |
| SEC-UPD-* | 변조, 미신뢰 키, 빈 운영 키 목록, downgrade/동일 버전, floor 미만, counter 재생, 만료, 플랫폼 불일치, http URL, hash/크기 불일치 | 거부 |
| SEC-FILE-01..03 | traversal, 절대/드라이브/UNC/`\\?\`/ADS/예약어/후행 점·공백/bidi, 디렉터리 junction 탈출 | 거부 |
| SEC-PROC-01 | 인자 주입 `x&echo INJECTED` (실제 ConPTY) | 단일 argv로 전달 |
| SEC-PROC-02 | 자식 종료 후 입력 | 거부 |
| SEC-CONV-01/02 | OSC 52/8/title, 4 MiB OSC, 1 MiB CSI, 1바이트 단위 UTF-8 분할, 한글 | 제거·정상 처리 |
| SEC-NET-01 | `0.0.0.0`, `::`, LAN 주소 바인드 | 설정·시작 모두 거부 (G4 미통과) |

## 미검증 / 차단됨

| 항목 | 상태 | 사유 |
|---|---|---|
| SEC-FILE-04 파일 symlink 탈출 (Windows) | **미검증 (ignored)** | symlink 생성 권한(개발자 모드/관리자) 없음 |
| Unix safe_path, Unix PTY, Linux/macOS 전체 | 미검증 | 해당 플랫폼에서 빌드·실행 안 함 |
| 모바일 하드웨어 키 mTLS (ADR-0005) | Android 구현, **실기기 미검증** / iOS 미구현 | 연결된 폰이 없어 Keystore, StrongBox, Conscrypt를 시험하지 못함. Android 시험 앱은 빌드만 했고 실행하지 않음 |
| SEC-DATA-* 저장 데이터 암호화 | Windows에서 부분 검증 | SQLCipher와 레코드별 AES-256-GCM, DPAPI를 사용한다. 평문 검색, 변조, 프로세스 강제 종료 시험은 통과했다. 정전, 다른 계정, Windows 비밀번호 재설정은 미검증이며 macOS·Linux는 미지원이다(ADR-0004) |
| 백업 복원(롤백) 탐지 | Windows에서 부분 검증 | DB와 anchor, 또는 데이터 폴더 전체를 되돌리면 네트워크를 열기 전에 시작을 거부한다. HKCU까지 같은 시점으로 되돌린 경우는 **탐지하지 못한다.** 복구 명령이 없고 3단계 리뷰에서 나온 문제를 고치는 중이므로 **실제 데이터 사용과 G4를 막는다.** 이미지·VM 전체 복원의 한계를 받아들일지는 아직 결정하지 않았다. 정전, 시스템 복원, 다른 계정은 미검증이다 |
| 데이터 폴더 권한 검사 | Windows에서 부분 검증 | 시작할 때 안전하지 않은 폴더와 레지스트리 권한을 거부한다. 두 번째 Windows 계정과 일부 드라이브는 미검증이다 |
| SEC-IPC-01 관리 IPC | 서버 미구현 | 메시지와 Windows pipe 부분만 시험했다. 다른 계정, 다른 PC의 SMB, RDP, OpenSSH, 관리자 권한 프로그램은 미검증이다. 네트워크 접속을 막는 `NU` 규칙은 DACL에 있는 것만 확인했고 실제 효과는 **미검증**이다. 같은 사용자의 악성 코드는 막지 못한다 |
| AppContainer 시험 | 과거 결과 (서브에이전트 보고) | C에 임시 프로필을 만들기 때문에 기본으로 실행하지 않도록 바꾸는 중이다. 이후 pipe 소스에서 다시 실행하기 전까지는 과거 결과로만 본다 |
| SEC-DOS-* handshake 폭주·rate limit | 부분 | 연결 수 제한과 일부 시간 제한만 있다. 서비스의 응답·본문·요청 시간 제한, IP별 제한, 메시지 속도 제한은 G4 전에 해결해야 한다. 부하 시험을 하지 않았다 |
| SEC-DOS-04 페어링 방해 | **미해결 (G4)** | 승인 정보를 저장하는 중에도 잘못된 토큰을 보내 세션을 끝낼 수 있다. 이것만으로 기기를 등록하거나 권한을 얻을 수는 없다 |
| SEC-EMERG-* | 부분 | WS 종료, 재시작 후 차단 유지, 차단·해제 경쟁을 시험했다. 이미 OS 소켓에 넘긴 데이터는 회수할 수 없다. 저장되지 않은 차단은 정전이나 강제 종료로 사라질 수 있다. 원격 명령 큐와 파일 전송은 아직 없다 |
| SEC-ISO-* 격리 탈출 | 미구현 | ADR-0003 |
| 실제 외부망 접속 | 차단됨 | G4 미통과, 외부 바인드 코드상 거부 |

## 알려진 한계
- ConPTY를 초기화할 수 있도록 Windows에서 시작 후 5초 안의 첫 커서 위치 질의에만 고정 `ESC[1;1R`로 응답한다(M4). ConPTY가 먼저 질의하지 않으면 자식 프로세스의 질의가 이 응답을 받을 수 있다.
- safe_path는 루트 내부 hard link를 탐지하지 않음.
- stdin 콘솔이 페어링 토큰을 stdout에 출력 (QR 표시 대체용) — 리다이렉트 시 파일에 남을 수 있음.
- Windows에서는 서버 키, Device CA, 기기 등록·폐기, 긴급 차단을 암호화해 저장하고 재시작 후에도 유지한다. 저장이 끝나기 전에 중단되면 변경이 사라질 수 있다. 같은 사용자의 악성 코드는 DPAPI로 키를 얻을 수 있다.
- 폰은 PC에 표시된 코드를 사용자가 입력하고 PC에서도 승인해야 인증서를 저장한다. "코드 일치 후 저장" 규칙은 **Dart에만** 있으며, 실제 폰과 실제 Bridge를 함께 쓰는 흐름은 시험하지 않았다.
- 인증서 응답을 만들었다고 해서 폰이 받았다는 뜻은 아니다. 응답이 사라지면 사용할 수 없는 기기가 최대 90일 동안 남을 수 있으므로 PC에서 폐기해야 한다.

## 보안 리뷰 수정 내역 (1차 리뷰, 2026-12-01)

각 수정은 수정을 되돌리면 실패하는 테스트로 확인했다(revert 검증).

| ID | 결함 | 수정 | 테스트 |
|---|---|---|---|
| M1 | 긴급 차단과 신규 연결 등록 사이 경쟁 → 연결 생존; WS 주기 재검사가 차단 미확인 | 차단 플래그를 연결 tracker mutex 안으로, register-then-authorize, `authorize()`가 차단 우선 검사 | `concurrent_register_never_escapes_emergency_lock`(200회×4스레드), `sec_emerg_02` |
| M2 | Windows 경로 포함 검사의 유니코드 소문자화 → Kelvin 기호 형제 디렉터리 junction 탈출 | 정규화된 경로 구성요소 정확 비교, 잘못된 UTF-16 거부 | `exact_containment_comparison`, `kelvin_sign_sibling_junction_rejected`(실제 junction) |
| M3 | WS upgrade 후 연결 permit 해제 → 무제한 WS | permit을 WS 수명에 귀속, 기기당 WS 4개 | `sec_dos_ws_01/02` |
| M4 | PTY reader가 모든 커서 질의에 blocking 응답 → 교착·바이트 주입 | Windows 시작 5초 내 첫 질의만 비차단 응답, `Drop`에서 자식 종료 | `startup_gate_*`, `drop_kills_child` (E2E 테스트는 Windows conhost가 자체 응답해 회귀 탐지 불가 — Unix 미검증) |
| L1 | `time` advisory | 0.3.47, MSRV 1.88 | `cargo audit` 0 |
| L2 | 느린 본문으로 페어링 슬롯 점유 | 페어링 listener 요청 timeout 10초 (408) | `sec_pair_dos_01` |
| L3 | accept 오류 busy loop | 100ms backoff | `accept_errors_back_off` |
| L5 | 기기 이름 bidi/보이지 않는 문자 → PC 승인 화면 위장 | 공통 금지 문자 규칙 (기기명·파일명) | `device_name_bidi_and_invisible_rejected` |

미처리(기록): L4 dedupe 용량(10k/24h)을 다 쓰면 기기가 막힐 수 있으므로 메시지 입력(G3)을 켜기 전에 다시 설계한다.

**이후 바뀐 내용:** L6의 길이 접두사는 SAS v2에서 추가했다(ADR-0006). 사용자의 결정에 따라 **기기 이름과 방 이름에서는 모든 이모지를 거부**한다. 파일 이름에는 이 이모지 규칙을 적용하지 않는다.

**이후 발견한 설계 결함:** SAS v1에서는 가짜 Bridge가 원하는 6자리 코드에 맞는 값을 2.7~4.4초 만에 찾을 수 있었다(메인 에이전트가 3번 시도해 모두 재현). v2에서는 먼저 값의 해시를 보내고 나중에 공개하는 방식으로 바꿨다. PC 코드를 폰에 입력하는 단계도 추가했다. 1·2차 Rust 리뷰와 Android 리뷰에서는 이 결함을 찾지 못했다. 따라서 **자동 테스트나 AI 리뷰를 독립 보안 검토로 보지 않는다.** 출시 전에는 사람이 하는 독립 보안 검토가 필요하다(RELEASE_CHECKLIST).

## 2차 리뷰 수정 (동시성 재검토)

| ID | 결함 | 수정 | 테스트 |
|---|---|---|---|
| F1 | half-open WS가 기기 WS 슬롯·listener permit을 영구 점유 | 30초 주기 Ping, 60초 무수신 시 종료 | `sec_dos_ws_03_idle_half_open_websocket_released` |
| F2 | 긴급 차단 중 페어링 listener 개시 경쟁 | 차단 먼저 설정 후 페어링 중지, 시작 시 재검사, 페어링 라우트 503, PC 승인도 거부 | `lock_inside_start_pairing_window_refuses_and_closes`, `sec_emerg_03` |

당시 남은 한계 중 하나는 해결했다. 차단 검사를 거치지 않는 `pairing().approve()` 공개 경로를 없앴고, 등록을 저장한 뒤에도 차단 상태를 다시 확인한다. Unix에서 PtySession을 Drop할 때 SIGHUP만 보내는 문제(F3)는 남아 있으며 Unix는 미검증이다.

## 이후 주요 수정 (2026-12-01)

아래 "재현"은 따로 적지 않았으면 서브에이전트 보고에 따른 것이다. 자세한 범위와 한계는 ADR-0004·0006과 `docs/design/`의 두 설계 문서에 있다.

| 결함 | 결과 | 상태 |
|---|---|---|
| 먼저 요청한 해제가 나중에 건 긴급 차단을 풀 수 있음 | 이전 코드에서 재현. 메인 에이전트가 다시 실행한 수정 후 테스트 통과 | 리뷰에서 해결 확인 |
| 같은 기기를 동시에 폐기하고 저장에 실패하면 저장됐다고 표시한 뒤, 재시작하면 기기가 되살아남 | 이전 코드에서 재현. 메인 에이전트가 다시 실행한 수정 후 테스트 통과 | 리뷰에서 해결 확인 |
| 응답을 읽지 않는 WebSocket은 차단 후에도 남을 수 있음 | 실제 mTLS 연결로 시험. 수정 중 타이밍 문제가 160회 중 6회 나타났고, 수정 후에는 160회 모두 통과 | 리뷰에서 해결 확인. 문제가 된 실제 Windows 동작은 직접 확인하지 못함 |
| 롤백 기록을 연결하면 모든 첫 실행을 거부함 | 실제 저장소 값으로 재현. 연결하기 전에 발견해 제품에는 영향 없음 | 수정함. 실제 시작 과정에 연결한 뒤 시험해야 함 |
| Tokio의 미리 읽기 때문에 pipe에서 다른 프로그램의 권한을 검사할 수 있음 | low IL 프레임이 허용되는 것을 재현. 첫 번째 수정도 실패해 구조를 바꿈. 이후 경쟁 시험 2,000회에서 모두 차단 | 리뷰에서 우회 경로를 찾지 못함. Windows, mio, Tokio가 바뀌면 다시 시험해야 함 |
| `bind`한 스레드가 끝나면 pipe 인스턴스 8개를 모두 쓸 수 없음 | Windows 11 26200에서 재현. 전용 I/O 스레드로 수정 | 리뷰에서 일시적 오류와 멈춘 스레드 문제가 추가로 나와 A12에서 수정했다. 서버 pipe에서 Tokio를 쓰지 않고, 정리 작업을 별도 스레드로 옮기고, 인스턴스를 16개로 늘렸다. 메인 에이전트가 다시 실행한 시험은 통과했다. 이후 리뷰에서 정리 작업 하나가 멈추면 연결 자리가 줄어드는 문제가 나와, A18에서 자리마다 작업 스레드를 나눴다. 메인 에이전트가 다시 실행한 시험은 통과했고 **독립 리뷰 중이다.** 커널 자체가 멈추는 상황은 시험하지 않았다 |

## 최종 통합 테스트 (2026-12-03)

개발을 모두 마친 뒤 한 번 실행한 전체 시험이다. 명령은 한 번에 하나씩, 이 순서로 실행했다. 모든 cargo 명령은 `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=2`로 실행했고, 빌드 폴더와 임시 폴더는 D의 새 폴더(`.work/full`)를 썼다. 소스는 고치지 않았다. **통과하지 못한 시험이 1개 있다.**

| 단계 | 명령 | 결과 |
|---|---|---|
| Rust 전체 시험 | `cargo test --workspace --locked --offline --all-targets --no-fail-fast` | **1439 passed / 1 failed / 13 ignored** (`test result` 24줄 합계). 실패 1개는 아래에 적었다 |
| clippy | `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 통과, 경고 0 |
| fmt | `cargo fmt --all -- --check` | 통과. `third_party`는 워크스페이스 `exclude`라 `--all`에 포함되지 않는다. 별도 설정 파일(rustfmt.toml)은 없다 |
| 릴리스 확인 | `cargo check --release -p bridge-daemon --locked --offline` | 통과, 경고 0 (컴파일만 했고 릴리스 빌드·실행은 하지 않았다) |
| 의존성 취약점 | `cargo audit --no-fetch` | 취약점 0건, 허용된 경고 5건. 모두 유지보수 중단(unmaintained) 4건(`chrono` RUSTSEC-2026-0543, `zbus_names` -0371, `zvariant` -0370, `zvariant_derive` -0372)과 yanked 1건(`pin-project-lite` 0.2.18)이다. 취약점 정보는 PC에 받아 둔 1596건 기준이다 |
| Flutter 분석 | `flutter analyze --no-pub` (apps/mobile) | No issues found |
| Flutter 시험 | `flutter test --no-pub` (apps/mobile) | **318 passed / 0 failed** (All tests passed) |
| Android 단위 시험 | `./gradlew --offline --no-daemon -Dorg.gradle.workers.max=2 :app:testDebugUnitTest` | BUILD SUCCESSFUL. 11개 시험 묶음에서 **145 tests / 0 failures / 0 errors / 12 skipped** (결과 XML 집계) |

Rust 묶음별 결과(passed / failed / ignored):

| 패키지 | 결과 |
|---|---|
| admin-view | 58 / 0 / 0 |
| agettalk-desktop | 32 / 0 / 0 |
| bridge-admin | lib 223 / 0 / 6, alloc 13, frames 31, locked_versions 3, protocol 131 (모두 0 failed, 0 ignored) |
| bridge-admin-cli | lib 13, main 0, pipe 1 (0 failed) |
| bridge-daemon | lib 216, main 50 (ignored 1), log_filter 2, recover_cli 2, rooms_live 7, security 59 (0 failed) |
| bridge-protocol | 26 / 0 / 0 |
| bridge-pty | lib 13, pty_fixture 0, pty_session 9 (0 failed) |
| bridge-remote | 118 / 0 / 1 |
| bridge-rooms | 130 / 0 / 0 |
| bridge-security | 93 / 0 / 1 |
| bridge-storage | **209 / 1 / 4** |

### 실패한 시험

- `bridge-storage` lib의 `store::tests::database_is_sqlcipher_and_needs_its_own_key` 하나가 실패했다. `crates/bridge-storage/src/store/tests.rs:1686`의 `assert_eq!(count(&right).unwrap(), 4)`에서 left 9, right 4라는 메시지가 나왔다.
- 이 시험만 따로 다시 실행해도 같은 값으로 실패했다. 재현되므로 우연한 실패가 아니다. 메모리나 파일 잠금 같은 환경 문제로는 보이지 않는다.
- 확인한 사실: 시험은 암호화된 DB에 표가 4개 있다고 가정하지만 `crates/bridge-storage/src/db.rs`는 표를 9개 만든다(audit, device, manifest, state, approval_key, host_key, profile, room, ssh_key). 표를 추가한 뒤 이 시험의 기대값을 갱신하지 않은 것으로 보이나 **원인은 코드를 읽어 추정한 것이고 고쳐서 확인하지 않았다.** 같은 시험의 앞쪽 검사(키 없이 읽을 수 없음, 레코드 봉인 키로 읽을 수 없음)는 실패 지점 앞에서 통과했다.
- 이 실패는 최종 통합 테스트를 통과하지 못했다는 뜻이다. 그대로 통과로 적지 않는다. 생산 코드는 고치지 않았다.
- **후속 조치(같은 날):** 원인은 시험의 기대값이 낡은 것이었다. 스키마 3에서 방 관련 표 5개가 추가되어 DB에는 표 9개가 있는 것이 맞다. 그래서 생산 코드는 그대로 두고 시험의 기대값만 4에서 9로 고쳤다(표 이름을 주석으로 남김). 이 시험만 다시 실행해 1개 통과를 확인했고, `cargo fmt -p bridge-storage -- --check`도 통과했다. **작업공간 전체를 다시 실행하지는 않았다.** 따라서 위 집계(1439 통과 / 1 실패)는 이번 실행의 기록 그대로 두고, 고친 시험은 단독 재실행으로만 확인되었다.

### ignored 시험과 사유 (코드에 적힌 그대로)

- bridge-admin(6): `measure_instances`와 `measure_threads`는 측정용이라 따로 실행해야 한다. `helper_skip`, `helper_squat_on_the_name`, `helper_watchdog`, `helper_worker_panic`은 다른 시험이 시작하는 보조 프로세스다.
- bridge-daemon(1): `exit_tests::child_process`는 실제 프로세스 시험이 시작하는 보조 프로세스다.
- bridge-remote(1): `db::oracle::tests::child_connect_with_packet_variable`은 `packet_dump_variable_prints_nothing`이 자식 프로세스로 실행한다.
- bridge-security(1): `safe_path::tests::sec_file_04_file_symlink_rejected`는 symlink 생성 권한(개발자 모드 또는 관리자)이 필요하다.
- bridge-storage(4): `a_short_name_gives_the_same_directory`는 시험 폴더가 있는 볼륨에 8.3 짧은 이름이 필요하다. `a_symlinked_lock_file_is_not_followed`와 `file_symlinks_are_refused`는 파일 symlink 권한이 필요하다. `measure_commits`는 측정용이다.
- 억지로 실행하지 않았다.
- Android의 skipped 12개는 `BridgeInteropTest`로, 실제 `agettalk-bridge` 실행 파일 경로를 `-P`로 주어야 켜지는 선택 시험이라 건너뛰었다(`RealBridge.kt`의 `assumeTrue`).

### 이번에 검증하지 않은 것

- 실제 SSH 서버와 MySQL, MariaDB, PostgreSQL, Oracle 서버에 연결하는 시험은 하지 않았다.
- iOS Swift 코드는 한 번도 컴파일하지 못했다(Mac 필요).
- Android·iOS 실기기 시험은 하지 않았다. Android는 JVM 단위 시험만 실행했다.
- 홈페이지 빌드, 서명, 릴리스는 하지 않았다.
- Windows 외 플랫폼(Unix 경로 검사, Unix PTY 등)은 이번에도 검증하지 않았다.
- 이 결과는 자동 시험이며 독립적인 사람의 보안 검토를 대신하지 않는다.

## 최종 통합 테스트 (2026-12-05, macOS·Linux Bridge, `feature/unix-bridge` 3dbfa31)

macOS·Linux 개발(S0–S11)과 검토 수정을 모두 커밋한 뒤 한 번 실행했다. 명령은 한 번에 하나씩, cargo는 컴파일 1개씩(`-j 1`) 실행했고 기존 빌드 폴더를 썼다(새 폴더 아님). 로그는 D의 `.work/final`에 두었다가 이 기록을 쓴 뒤 지웠다. **Linux 전체 실행에서 통과하지 못한 시험이 1개 있다.**

| 단계 | 명령 | 결과 |
|---|---|---|
| Windows Rust 전체 시험 | `cargo test --workspace --locked --offline --all-targets --no-fail-fast` (`RUST_TEST_THREADS=2`) | **1522 passed / 0 failed / 13 ignored** (`test result` 34줄 합계) |
| Windows 형식·lint·릴리스 확인 | `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check --release -p bridge-daemon` | 모두 통과 |
| 의존성 취약점 | `cargo audit --no-fetch` | 취약점 0건, 허용된 경고 5건(unmaintained 4, yanked 1). PC에 받아 둔 정보 기준 |
| Linux 전체 시험 (Docker) | `scripts/linux-check.sh test --workspace --exclude agettalk-desktop --all-targets --no-fail-fast -- --test-threads=2` | **1153 passed / 1 failed / 10 ignored.** 실패는 아래 |
| 실패 묶음 재실행 | `scripts/linux-check.sh test -p bridge-storage --lib store::recovery` | 27 passed / 0 failed. 전체 실행은 다시 하지 않았다 |
| bridge-os (ignored 포함) | `... test -p bridge-os -- --include-ignored` | 59 passed / 0 failed |
| 두 계정 시험 (uid 1000/1001) | `scripts/linux-check.sh cross-account` | 관리 통로·잠금 해제 통로 두 쌍 모두 통과 |
| Linux 처음부터 끝까지 | `scripts/linux-check.sh e2e` | 모든 단계 통과 |
| Linux lint | `... clippy --workspace --exclude agettalk-desktop --all-targets -- -D warnings` | 통과 |
| macOS 교차 lint | `... clippy --target aarch64-apple-darwin -p bridge-os -p bridge-pty -p bridge-admin --all-targets -- -D warnings` | 통과. **컴파일 검사만이며 이 세 패키지뿐이다** |
| Linux 설치 파일 | `scripts/linux-check.sh package`, `pkg-test` (Debian 12 컨테이너) | 3dbfa31에서 `.deb`와 `.tar.gz` 생성, 설치·제거 시험 통과. 서명 없는 개발 빌드 |
| Flutter | `flutter analyze --no-pub`, `flutter test --no-pub` | No issues / **343 passed** |
| Android 단위 시험 | `./gradlew --offline --no-daemon :app:testDebugUnitTest` | 156 tests / 0 failures / 12 skipped(`BridgeInteropTest`, 선택 시험) |

### 실패한 시험

- Linux의 `bridge-storage` `store::recovery::tests::what_a_start_refuses_recover_refuses_too`가 전체 실행에서 한 번 실패했다(`tests.rs:591`, `Recovery::inspect`가 `InUse`를 돌려줌). 같은 묶음만 다시 실행하면 통과했다.
- 추정 원인: 같은 시험 프로세스의 다른 시험이 보조 프로세스를 만드는 순간(fork와 exec 사이)에 자식이 잠금 파일 설명자를 잠시 함께 갖는다. **확인하지 않았고 고치지 않았다.** 간헐 실패로 남아 있다.

### 이번에 검증하지 않은 것

- **macOS는 실행한 적이 없다.** `bridge-storage`, `bridge-daemon`, `bridge-admin-cli`, `admin-view`, 데스크톱 프로그램은 Mac용으로 컴파일한 적도 없다. `docs/MACOS-ko.md`의 확인 목록을 소유자가 Mac에서 실행해야 한다.
- Linux는 Docker 컨테이너에서만 시험했다. systemd로 실제 실행, 재부팅, 실제 PC, 휴대폰 페어링, ARM Linux는 미검증이다(`docs/LINUX-ko.md` 확인 목록).
- 전원 차단 시험, 실제 SSH·DB 서버, iOS 컴파일, 실기기, 서명·배포는 하지 않았다.
- `SKIPPED`와 `ignored`는 통과가 아니다.

## AI CLI 방 (S6–S12), 실행일 2026-12-08, HEAD 9cf3959

Windows 11에서 별도 target(`target-s12`)으로 전체 시험을 **정확히 1회**(`--no-fail-fast`) 실행한 확정 결과다. 실제 Bridge와 GUI는 직접 실행하지 않았고, 시험 하니스가 띄우는 것만 있었다. **Linux 결과는 아래 표에 추가 예정**이다(별도 에이전트가 같은 HEAD로 실행 중이며 이 절에서는 비워 둔다).

### 이전 실행(2026-12-07, HEAD 1efadbf)의 이력

이전 실행에서는 4건이 실패했고, 그 뒤 제품 코드는 바꾸지 않고 시험 쪽만 고쳤다(커밋 9cf3959). 당시 실패와 원인은 다음과 같다.

1. `bridge::tests::a_newer_record_while_running_stops_all_saving` — 정리 단계에서 시험용 폴더가 "다른 프로세스가 사용 중"(os error 32)으로 남아 `unwrap_err()`가 `Ok`를 받음.
2. `exit_tests::nothing_else_ends_the_process` — 소스 검사 시험의 허용 목록이 새 AI 방 시험 코드의 `exit` 메서드 정의를 몰랐음.
3. `sec_proto_ws_validation_and_dedupe` — AI 방 기능 이후 `message.send`의 오류 코드가 바뀌었는데 시험 기대가 갱신되지 않음.
4. `no_fixture_uses_the_temp_directory_or_the_old_default` — 소스 검사 시험이 `launch.rs`의 `temp_dir()` 사용에 걸림.

같은 커밋에서 폴더 라벨 검토 지적(expectedDigest, 중복, 롤백 기록 설명)도 반영했고, 롤백 기록 칸은 선택 사항임을 설명에 적었다. 이번 확정 실행에서는 위 4건이 모두 통과했다.

### 명령과 결과

| 항목 | 명령 | 결과 |
|---|---|---|
| 픽스처 빌드 | `cargo build -p bridge-pty --bin agettalk-pty-fixture` | 성공 |
| Windows Rust 전체 시험 | `cargo test --workspace --locked --offline --no-fail-fast -j 4` (1회, 로그 `.work/tmp/s12-final-win.log`) | **2010 passed / 0 failed / 13 ignored** (doc 시험 포함) |
| clippy | `cargo clippy --workspace --all-targets --locked --offline -j 4 -- -D warnings` | 통과 |
| 형식 | `cargo fmt --check` | 통과 |
| 의존성 취약점 | `cargo audit --no-fetch` | 취약점 0건, 허용된 경고 5건(unmaintained 4: chrono, zbus_names, zvariant, zvariant_derive / yanked 1: pin-project-lite). PC에 받아 둔 정보(1596건) 기준 |
| 릴리스 확인 | `cargo check --release -p bridge-daemon` | 통과 |
| 출시 의존성 | `cargo tree -p bridge-daemon -e normal,build,features` | `test-hooks`가 한 건도 나타나지 않음(0건) |
| Flutter | `flutter analyze` / `flutter test` (전체 1회) | No issues / **586 passed**, 실패 0 |
| Android 단위 시험 | `./gradlew --offline --no-daemon :app:testDebugUnitTest` | BUILD SUCCESSFUL. 단, 이번 호출에서 `:app:testDebugUnitTest`는 **UP-TO-DATE**(입력이 같아 다시 실행하지 않음)였고, 보고된 결과는 직전 실행(2026-12-07 23:44)의 XML이다: 13개 묶음 161 tests / 0 failures / 0 errors / 12 skipped(`BridgeInteropTest`) |
| Linux | 아래 표에 추가 예정 | |

### 크레이트별 집계 (passed / failed / ignored, doc 시험 포함)

| 크레이트 | passed | failed | ignored |
|---|---|---|---|
| admin-view | 88 | 0 | 0 |
| agettalk-desktop | 62 | 0 | 0 |
| bridge-admin (lib 227, alloc 16, frames 31, locked_versions 3, protocol 136, doc 96) | 509 | 0 | 6 |
| bridge-admin-cli (lib 19, pipe 1) | 20 | 0 | 0 |
| bridge-daemon (lib 400, bin 50, log_filter 2, recover_cli 2, rooms_live 10, security 61, doc 11) | 536 | 0 | 1 |
| bridge-os (lib 5, exe_identity 12) | 17 | 0 | 0 |
| bridge-protocol | 29 | 0 | 0 |
| bridge-pty (lib 61, pty_session 16) | 77 | 0 | 0 |
| bridge-remote | 118 | 0 | 1 |
| bridge-rooms | 154 | 0 | 0 |
| bridge-security (lib 99, doc 5) | 104 | 0 | 1 |
| bridge-storage | 296 | 0 | 4 |
| **합계** | **2010** | **0** | **13** |

`ignored` 13개는 통과로 세지 않는다. 이전 기록과 같은 시험들이다.

### 실패한 시험

없음. 이번 실행에서 실패한 시험은 없었고, 실패 시험의 단독 재실행도 하지 않았다.

### 이번에 검증하지 않은 것

- **Linux는 이 절에서 비워 둔다.** 같은 HEAD의 Linux 결과는 아래 표에 추가 예정이다.
- **macOS와 Swift는 실행하지 않았다.**
- iPhone, Duo 등 실기기는 시험하지 않았다.
- 실제 외부망(인터넷)을 통한 접속(C6/G4)은 실행하지 않았다.
- Windows 설치 파일은 다시 만들지 않았다.
- Android `BridgeInteropTest` 12개는 실제 Bridge 실행 파일 경로를 주어야 켜지는 선택 시험이라 **건너뛰었다**(통과 아님).
- Android 단위 시험은 이번 호출에서 다시 실행되지 않고 직전 결과가 재사용되었다(위 표 참고). Android 소스는 직전 실행 이후 바뀌지 않았으나 이번에 새로 실행한 것은 아니다.
- `SKIPPED`와 `ignored`는 통과가 아니다.

## AI 그룹 채팅 · 위임(MCP) · 예약 (S13+), 실행일 2026-12-09, 브랜치 `feature/ai-cli-rooms` (미커밋 작업 트리)

환경: Windows 11, Rust 1.100.1, Flutter/Dart 3.13.7, Gradle 9.3.1. **실제 CLI·실기기·Mac·iOS·외부 네트워크는 실행하지 않았다.** 위임, MCP 서버, 예약, 상시 승인은 빌드 게이트가 모두 꺼져 있다.

| 항목 | 명령 | 결과 |
|---|---|---|
| 형식·lint | `cargo fmt --all`, `cargo clippy --workspace --all-targets -j 1 -- -D warnings` | 통과 (exit 0) |
| Rust 전체 | `cargo test --workspace --no-fail-fast -j 1` | **2838 passed / 0 failed / 13 ignored** (재검토 수정 후) |
| Flutter | `flutter analyze` / `flutter test -j 1` | 이상 없음 / **930 passed, 3 skipped, 0 failed** (재검토 수정 후; 실패 1건은 오류 코드 허용 변경에 맞춰 시험을 고쳐 통과) |
| Android JVM | `gradlew --offline :app:testDebugUnitTest` | BUILD SUCCESSFUL (재검토 수정 후, 새 승인 3종 거부 시험 포함) |
| 의존성 취약점 | `cargo audit --no-fetch` (2026-12-03 DB) | 취약점 0건, 경고 5건(관리 중단 4, 철회 1). 새 의존성(jiff, jiff-tzdb, toml_edit, toml_writer)은 지적 없음. DB가 6일 지난 것 |

### 독립 보안 검토(읽기 전용 3건)와 수정
- 위임·MCP·승인: 토큰 없이 접근, 에이전트 출력의 명령화, 서명 재사용 경로는 찾지 못함. 수정한 것: 작업별 완료 코드, 전달 불명·취소 시 채널 정지 후 잠금 해제, MCP 처리 분리 실행, 위임 한도 직렬화, 긴급 잠금의 전체 토큰 폐기, 토큰 유출 필터·출력 마스크, 쓰기 지시문 길이 제한과 서명 텍스트 v2, 대기 기한, 상위 작업 종료 재확인.
- 루트 폴더·CLI 등록: 경로 탈출·argv 주입은 찾지 못함. 수정한 것: 등록 쓰기 분리 실행과 직전 재확인, 임시 파일 먼저 쓰고 CAS·이름 변경, 프로젝트 폴더 정체 전달, 민감 폴더(`ai_cli_config`), 틀린 `@`/`#` 단어 거부, 예약 핸들, 버전 감지 강화 등.
- 휴대폰 서명·카드: 게이트 우회 불가 확인. 수정한 것: 숨은 문자 경고·서명 버튼 잠금, 대조의 fail-closed와 서명 직전 재대조, 새 열거 값 허용, 잠금 시 정리, 대기 중 카드 보호.
- 시험이 처음 드러낸 실제 결함: MCP 설정 JSON 검증이 항상 실패, 위임 큐 FIFO 순서, MCP `get_messages` 본문 경로, 휴대폰 turn/typing 처리.

### 미해결 / 켜기 전 결정 (게이트 켜기 전 필수)
- `ro`(읽기 전용)는 샌드박스가 아니라 권고. 상시 승인과 위임 게이트는 결정 전까지 꺼 둔다.
- 휴대폰이 예약 정책(겹침·재시도 등)과 정의 해시를 직접 검증하지 못함(카드에는 해시만 표시). tzdb 재승인 경로의 일정 ID 불일치.
- `ai.approve` 서명이 선택한 옵션을 묶지 않음. approve-v1 새 3종 벡터와 네이티브 서명은 미작성(게이트 꺼짐).
- `waiting_child` 상위 작업 만료 시 하위 작업이 계속 실행됨. 출력 마스크는 자기 채널 토큰만, 읽기 경계에서 앞 7바이트까지 보일 수 있음.
- 미검증: 실제 CLI(한도 문구, MCP 연결, 모델 목록), 실기기, Mac/iOS/Linux 실행, Windows `subst`·파일 ID 실동작, 외부 네트워크(포트 포워딩), 서명·배포.

### 2차 재검토 (2026-12-09, 수정 코드 독립 검토) 결과와 수정
- 확인된 문제: 중지한 채널의 프로젝트 잠금이 프로세스 종료 전에 풀림, `dispatching` 고착과 전달 불명 경합, 취소가 하위 작업이 남아도 성공 보고, 거부된 `final` 메시지가 기록에 남음, 정리가 폴더 보유 상태까지 삭제, 팬아웃 정리 오보, 토큰 발급 경합, 백업 정리가 다른 에이전트 백업 삭제.
- 모두 수정하고 시험 추가. 후속 전체 시험(위 표)에서 통과.
- 남은 한계: ConPTY 재그리기가 토큰을 두 번의 읽기에 걸쳐 쪼개면 출력 마스크가 놓칠 수 있음(Windows 실행 확인 필요: 좁은 터미널에서 `env | findstr AGETTALK`). 고착된 채널의 잠금을 풀 소유자 명령 없음. `textEquals` 감시 조건 미구현(채널 출력을 읽지 않는 규칙과 충돌, 결정 필요). 실행 중 상위 작업 종료 시 읽기 전용 하위 작업은 자기 만료까지 진행. Swift 새 시험은 Mac에서 미실행.
