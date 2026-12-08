# 문서 색인

**English summary.** Index of the design, protocol, security and operations documents. Most documents are Korean. Start
with `SPEC.md`, then `security/THREAT_MODEL.md` and `PROTOCOL.md`. Documents marked "design" in their header describe intent;
check the status line at the top of each file, and `security/SECURITY_TEST_RESULTS.md` for what was actually verified.

각 문서 맨 위의 상태 표기(설계안, 구현됨, 미검증 등)를 먼저 확인하세요. 설계 문서는 구현 결과가 아닙니다. 실제로 시험한
범위는 [security/SECURITY_TEST_RESULTS.md](security/SECURITY_TEST_RESULTS.md)가 기준입니다.

## 시작하기

| 문서 | 내용 |
|---|---|
| [../README.md](../README.md) | 프로젝트 소개, 상태 표, 빠른 시작 |
| [INSTALL.md](INSTALL.md) | 개발 빌드, 시험용 환경 변수, 데이터 폴더 규칙 |
| [BUILDING.md](BUILDING.md) | Windows, Android, iOS, 홈페이지 단계별 빌드 |
| [NETWORK.md](NETWORK.md) | 직접 연결, 포트, 외부 접속 구성 |
| [RECOVERY.md](RECOVERY.md) | 기기 분실, 긴급 차단, 키/저장소 복구 |

## 명세와 계획

| 문서 | 내용 |
|---|---|
| [SPEC.md](SPEC.md) | 기능명세와 보안 조건 요약, 비범위 |
| [PROTOCOL.md](PROTOCOL.md) | Bridge와 모바일의 단일 계약(프로토콜 v1 초안). 바꾸면 양쪽을 함께 수정 |
| [DEV_PLAN.md](DEV_PLAN.md) | 단계별 개발 계획과 보안 게이트(G0-G5) |

## 보안

| 문서 | 내용 |
|---|---|
| [security/THREAT_MODEL.md](security/THREAT_MODEL.md) | 자산, 진입점, 공격자, 방어, 비범위 |
| [security/SECURITY_REQUIREMENTS.md](security/SECURITY_REQUIREMENTS.md) | 요구사항, 구현 위치, 시험 ID 매핑 |
| [security/SECURITY_TEST_RESULTS.md](security/SECURITY_TEST_RESULTS.md) | 실제 실행한 시험과 결과, 미검증 항목 |
| [../SECURITY.md](../SECURITY.md) | 취약점 비공개 제보 방법 |

## 설계 결정 기록 (ADR)

| 문서 | 내용 |
|---|---|
| [adr/0001-rust-native-bridge.md](adr/0001-rust-native-bridge.md) | Rust Bridge 채택, Node/Electron 폐기 |
| [adr/0002-tls-pairing-listener.md](adr/0002-tls-pairing-listener.md) | TLS 정책과 분리된 페어링 listener |
| [adr/0003-isolation-labels.md](adr/0003-isolation-labels.md) | 격리 라벨 사용 조건 |
| [adr/0004-db-encryption-and-keys.md](adr/0004-db-encryption-and-keys.md) | 저장소 암호화(SQLCipher)와 키 보관 |
| [adr/0005-mobile-hardware-key-mtls.md](adr/0005-mobile-hardware-key-mtls.md) | 모바일 하드웨어 키와 mTLS |
| [adr/0006-sas-commitment.md](adr/0006-sas-commitment.md) | 페어링 확인 코드(SAS) commitment |

## 설계 문서 (`design/`)

| 문서 | 내용 |
|---|---|
| [design/admin-ipc-and-gui.md](design/admin-ipc-and-gui.md) | 관리 IPC와 egui 관리 화면 설계 원문 |
| [design/admin-gui.md](design/admin-gui.md) | PC 관리 GUI(`agettalk-desktop`) 설계 |
| [design/storage-rollback-and-acl.md](design/storage-rollback-and-acl.md) | 백업 복원 롤백 감지와 데이터 폴더 권한 |
| [design/ssh-db-rooms-and-mobile.md](design/ssh-db-rooms-and-mobile.md) | SSH, DB 방과 모바일 연동 |
| [design/ai-talk-group.md](design/ai-talk-group.md) | AI 단체방(lane, 라우팅, 순서, 한도) 설계 |
| [design/ai-talk-orchestration.md](design/ai-talk-orchestration.md) | MCP, 위임, CLI 자동 등록, 스케줄러 설계(미구현, 기본 비활성) |
| [design/mobile-approval-key-channel.md](design/mobile-approval-key-channel.md) | 모바일 승인 키 MethodChannel 계약 |
| `design/shutdown-endings.json` | 종료 사유 문구 데이터 |

## 릴리스

| 문서 | 내용 |
|---|---|
| [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) | 공개 전 차단 조건과 플랫폼별 확인 항목 |
| [RELEASING.md](RELEASING.md) | GitHub Releases 절차, 자산 이름, 체크섬, 서명 |
| [../CHANGELOG.md](../CHANGELOG.md) | 변경 이력 |

## 다른 위치의 문서

| 문서 | 내용 |
|---|---|
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | 기여 방법과 보안 규칙 |
| [../THIRD_PARTY.md](../THIRD_PARTY.md) | 벤더링한 외부 crate와 라이선스 |
| [../apps/mobile/ios/AGETTALK_IOS_NOTES.md](../apps/mobile/ios/AGETTALK_IOS_NOTES.md) | iOS 네이티브 보안 코드와 Mac 검증 절차 |
