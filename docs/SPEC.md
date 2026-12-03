# AGETTALK 기능명세 (구현 기준)

**AGETTALK — One messenger. Any agent.** 사용자 PC의 AI 에이전트/범용 CLI와 모바일 메신저를 직접 연결하는 독립형 플랫폼. 중앙 서버·계정·메시지 릴레이 없음.

원문 요구: `AGETTALK_CLAUDE_CODE_REQUEST.md`. 프로토콜: `PROTOCOL.md`. 보안: `security/`.

## 구성요소

| 구성 | 위치 | 기술 |
|---|---|---|
| Bridge Daemon (실제 서버) | `crates/bridge-*` | Rust, Tokio, Axum, rustls(TLS 1.3, mTLS), portable-pty, vt100 |
| Desktop GUI (관리 화면) | `apps/desktop` | Rust + egui, Admin IPC로 Daemon 제어 (GUI 종료 ≠ Daemon 종료) |
| Mobile | `apps/mobile` | Flutter, `io.initl.agettalk` |
| 홈페이지 | `apps/website` | Next.js static export |

## 핵심 기능과 보안 조건 요약

1. **페어링**: PC에서 시작 → QR(주소, SPKI pin, 1회 토큰) → 모바일 pin 검증 → CSR → 양측 SAS 확인 → PC 승인 → 기기 인증서 발급. (PROTOCOL §2)
2. **인증**: mTLS 필수, 등록·폐기·만료를 연결 중에도 재확인. 폐기 시 활성 연결 종료.
3. **채팅방 = 독립 CLI 세션**: PC에서 승인된 실행 프로필로만 생성. executable+args 분리, 셸 프로필은 고위험. 방마다 PTY·파서·입력 큐, control lease로 동시 쓰기 직렬화. CLI 종료 시 입력 잠금.
4. **변환**: PTY → vt100 상태 → 정제 텍스트/스냅샷 → `message.output`. 모바일은 파서 없음.
5. **승인**: verified(Bridge 통제 계층) vs detected(PTY 감지) 구분. 모바일은 optionId만 전송, 서버가 1회 소비 후 입력 바이트 결정. `delivery_unknown` 시 재전송 없음.
6. **동기화**: 브릿지 단위 sequence 커서, replay 후 live.
7. **파일**: mTLS HTTPS, chunk + SHA-256 + staging + atomic commit, 덮어쓰기 승인, 자동 실행/압축해제 없음.
8. **긴급 차단**: 로컬에서만 설정/해제.
9. **업데이트**: Ed25519 서명 manifest, downgrade 차단.
10. **저장**: Bridge SQLite가 원본 (SQLCipher 목표), 원시 터미널 로그 기본 비저장.

## 명시적 비기능 / 비범위
중앙 회원가입·로그인·JWT 서버, Telegram 등 외부 메신저, 텔레메트리/광고/분석 SDK, APNs/FCM 중계(MVP), UPnP, 자동 릴레이.

## 격리 라벨
ADR-0003 참조 — 실제 격리 검증 전 "Restricted/Workspace" 표기 금지.
