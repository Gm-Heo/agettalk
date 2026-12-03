# 남은 기능 구현 계획 (2026-12-03, 설계만 — 구현 전)

모바일에서 빠진 기능 대부분은 Bridge 작업이 함께 필요하다. 아래 순서로 나눠 만든다.
게이트: S1–S5 뒤 G2, S6–S7 뒤 G3, S8–S9 뒤 G4. 공유기 포트 개방은 G4와 실제 외부망 시험 전에는 하지 않는다.

| 조각 | 내용 | 규모 | 담당 |
|---|---|---|---|
| S0 | PROTOCOL §11과 Rust·Dart 타입: `message.output`, `room.state`, `session.ended`, `input.key`, `room.resize`, `interaction.detected`, `sync.snapshot` | S | implementer |
| S1 | PC에서만 만드는 AI 실행 프로필(절대 경로, argv, cwd, env 허용 목록, mode). digest에 실행 파일 SHA-256 포함. 저장 스키마 V4, 관리 IPC·GUI | M | senior-coder |
| S2 | AI 방, PTY 세션, 입력과 lease. `bridge-pty` 연결, Job Object, 출력 병합·상한, 실행 직전 digest 재확인 | L | senior-coder |
| S3 | Universal Parser(`bridge-pty/converter.rs`): 스트리밍·화면 모드 구분, 완료 불확실 표시 | M | implementer |
| S4 | 기록, 이벤트 로그, replay·sync, 보존 기간·삭제. 변환된 출력만 저장 | L | senior-coder |
| S5 | 모바일 AI 채팅 UI, 재접속·sync 상태, 로컬 캐시 | L | implementer + senior-coder |
| S6 | 서명하는 `control.*` (새 도메인 `agettalk-ctl-v2`, 필드 길이 접두) | M | senior-coder |
| S7 | 감지된 입력 요청(항상 `detected`)과 `approval.response`의 실제 PTY 전달. 이후 선택으로 Claude 어댑터(`verified`) | M+M | senior-coder |
| S8 | 파일 업·다운로드: 청크, SHA-256, quota, 원자적 확정, 덮어쓰기는 S6 서명. junction/symlink 차단 | L | senior-coder |
| S9 | PC 상태, 프로세스·세션 관리(종료는 S6 서명). 화면 캡처는 마지막 | M | implementer + senior-coder |
| S10 | 기기 인증서 갱신 (S1–S9와 독립) | M | senior-coder |
| S11 | SSH keyboard-interactive/OTP (독립) | M | senior-coder |

## 소유자 결정 항목 (아직 확정 아님, 괄호는 권장)

1. 대화 기록 저장 위치 (별도 기록 DB, 행 단위 봉인. 단 옛 백업으로 되돌린 기록은 감지 못 함)
2. `control.*` 서명 키 (생체 인증이 붙는 approve-v1 키. PROTOCOL §5 개정)
3. 모바일 대화 캐시 (암호화 저장 + 삭제 버튼)
4. Claude 어댑터 (범용 경로 완성 후 S7에서)
5. 프로세스 범위 (사용자 프로세스 목록, 종료는 비승격 소유 프로세스만 매번 서명)
6. 화면 캡처 (PC에서 켜야 동작, 매번 서명, 마지막에 구현)
7. 격리 라벨 (우선 작업 폴더·Full Access·Shell만, AppContainer는 별도 조각)
8. iOS는 Mac 빌드가 있어야 검증 가능

별도: 휴대폰 긴급 차단은 SPEC에서 제외되어 있다.

## 주요 위험

- 해시 확인과 실행 사이의 실행 파일 교체: 프로필 폴더 ACL 제한, 실행 후 재확인
- 출력 폭주: 상한·병합·누락 알림
- CLI 출력으로 흉내 낸 승인 문구: 감지 결과는 verified로 표시하지 않고, 보낼 바이트는 서버가 가진다
